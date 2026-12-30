//! Assembly of the storage and command contracts of J1.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use nos_adapter::backend::{AdapterBackend, ConnectionTarget};
use nos_adapter::credentials::CredentialRefs;
use nos_adapter::errors::AdapterError;
use nos_adapter::events::{AlarmSink, EventSink, HubConfig, NotificationHub, ResyncSink};
use nos_adapter::package::AdapterCatalog;
use nos_adapter::registry::AdapterRegistry;
use nos_adapter::supervisor::{AdapterSupervisor, SupervisorConfig};
use nos_compat::loader::load_folder_tolerant;
use nos_compat::ncs_models::NcsModelSource;
use nos_connect::netconf_client::{Connector, DeviceSession, NetconfConnector};
use nos_connect::profile::{
    DeviceProfile, ModelSource, ProfileAdapterSettings, ProfileRegistry, ProfileTransport,
};
use nos_connect::schemas::CacheSchemas;
use nos_data::tree::DataTree;
use nos_data::xpath::{Expression, Prefixes, XPathContext};
use nos_devices::drifts::DriftReport;
use nos_devices::errors::DeviceError;
use nos_devices::identifiers::MasterKey;
use nos_devices::inventory::{Device, Inventory};
use nos_devices::sync::SyncReport;
use nos_north::commands::{
    ChangeNature, Engine, HistoryFilter, LinePath, PackageState, ServiceList, ServicesEngine,
    TransactionsEngine,
};
use nos_north::errors::NorthError;
use nos_services::cycle::{CycleEntry, CycleServices, OperationService, TransactionExecutor};
use nos_services::memory::{
    AnnexesService, DevicesState, MemoryStorage, ServiceFreshness, ServiceLoading,
};
use nos_services::memory::{DATA_ANNEX_PREFIX, IdInstance, MEMORY_ANNEX_PREFIX, ServiceMemory};

/// Versioned server configuration stored as a single commit annex.
const SERVER_CONFIG_ANNEX_KEY: &str = "server_configuration";
/// Prefix of replicated device YANG schema bundles in the store annexes.
const SCHEMA_BUNDLE_ANNEX_PREFIX: &str = "schemas/bundle/";

#[derive(serde::Serialize, serde::Deserialize)]
struct ReplicatedSchemaBundle {
    xml_library: String,
    modules: Vec<(String, String)>,
}

/// Adds every node in `source` to `target` while preserving unrelated siblings already present.
fn merge_tree_contents(
    target: &mut DataTree,
    source: &DataTree,
) -> Result<(), nos_data::errors::DataError> {
    fn merge_node(
        target: &mut DataTree,
        source: &DataTree,
        path: &nos_data::path::DataPath,
    ) -> Result<(), nos_data::errors::DataError> {
        if target.obtain(path).is_none() {
            if let Some(subtree) = source.sub_tree(path) {
                target.graft(path, subtree)?;
            }
            return Ok(());
        }
        let children = source
            .obtain(path)
            .map(|node| {
                node.children()
                    .into_iter()
                    .map(|child| child.path())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if children.is_empty() {
            if let Some(subtree) = source.sub_tree(path) {
                target.graft(path, subtree)?;
            }
        } else {
            for child in children {
                merge_node(target, source, &child)?;
            }
        }
        Ok(())
    }

    for root in source.roots() {
        merge_node(target, source, &root.path())?;
    }
    Ok(())
}
use nos_services::preview::{PreviewOptions, make_preview, render_changes};
use nos_services::servicepoint::ServicePointRegistry;
use nos_services::servicepoint::{Implementation, ServiceCallback};
use nos_services::template::Template;
use nos_services::template::evaluation::{
    Effects, SchemasProvider as FournisseurSchemasService, TemplateContext,
};
use nos_store::engine::{CommitNumber, DeviceId, Store, StoreOptions, Timestamp};
use nos_store::format::SchemasProvider;
use nos_store::history_log::TimeFilter;
use nos_store::history_log::{CommitSummary, DetailCommit, LogFilter};
use nos_store::returned::PrepareReturn;
use nos_txn::application::{ApplicationReport, OptionsApplication};
use nos_txn::confirmed::{ConfirmationReport, OptionsConfirmation};
use nos_txn::locks::{LockGuard, LockManager};
use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint};
use nos_txn::tracked::UnfinishedTransaction;
use nos_txn::transaction::{
    Clock, DeviceProvider, OptionsTransaction, ReturnTarget, ReturnVerifier, SystemClock,
    Transaction, TransactionContext, TransactionSettings,
};
use nos_yang::context::{ContextBuilder, SchemaFingerprint, YangContext};
use nos_yang::library::{Conformance, ModuleEntry, ModuleSet};
use serde::Deserialize;
use tracing::Instrument as _;

struct CallbackTraceAdapter(Arc<dyn nos_services::servicepoint::ExternalServiceCallback>);

impl nos_services::servicepoint::ExternalServiceCallback for CallbackTraceAdapter {
    fn create(
        &self,
        mut context: nos_services::servicepoint::CallbackContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<
            nos_services::servicepoint::CallbackResult,
            nos_services::servicepoint::ExternalCallbackError,
        >,
    > {
        if context.traceparent.is_none() {
            context.traceparent = current_traceparent();
        }
        let point = context.point.clone();
        let callback = Arc::clone(&self.0);
        Box::pin(async move {
            let start = std::time::Instant::now();
            let span = tracing::info_span!("rappel_python", point = %point);
            let outcome = callback.create(context).instrument(span).await;
            crate::observability::observe_python_callback(&point, start.elapsed());
            outcome
        })
    }

    fn pre_modification(
        &self,
        mut context: nos_services::servicepoint::ChangeContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<(), nos_services::servicepoint::ExternalCallbackError>,
    > {
        if context.traceparent.is_none() {
            context.traceparent = current_traceparent();
        }
        let point = context.point.clone();
        let callback = Arc::clone(&self.0);
        Box::pin(async move {
            let start = std::time::Instant::now();
            let span = tracing::info_span!("rappel_python_pre_modification", point = %point);
            let outcome = callback.pre_modification(context).instrument(span).await;
            crate::observability::observe_python_callback(&point, start.elapsed());
            outcome
        })
    }

    fn post_modification(
        &self,
        mut context: nos_services::servicepoint::ChangeContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<(), nos_services::servicepoint::ExternalCallbackError>,
    > {
        if context.traceparent.is_none() {
            context.traceparent = current_traceparent();
        }
        let point = context.point.clone();
        let callback = Arc::clone(&self.0);
        Box::pin(async move {
            let start = std::time::Instant::now();
            let span = tracing::info_span!("rappel_python_post_modification", point = %point);
            let outcome = callback.post_modification(context).instrument(span).await;
            crate::observability::observe_python_callback(&point, start.elapsed());
            outcome
        })
    }

    fn capabilities(&self) -> nos_services::servicepoint::CallbackCapabilities {
        self.0.capabilities()
    }

    fn dependencies(&self) -> Vec<String> {
        self.0.dependencies()
    }
}

fn current_traceparent() -> Option<String> {
    use opentelemetry::trace::TraceContextExt as _;
    use tracing_opentelemetry::OpenTelemetrySpanExt as _;
    let context = tracing::Span::current().context();
    let span = context.span();
    let span_context = span.span_context();
    span_context.is_valid().then(|| {
        format!(
            "00-{}-{}-{:02x}",
            span_context.trace_id(),
            span_context.span_id(),
            span_context.trace_flags().to_u8()
        )
    })
}

mod devices_projection;
mod multi_device_plan;
pub mod onboarding;
mod preview_mask;
mod private_candidate;
mod resource_manager;
mod service_north;

pub use onboarding::{
    CompiledSchemaCache, DEFAULT_COMPILED_SCHEMA_CACHE_CAPACITY,
    DEFAULT_FETCH_HOST_KEYS_PARALLELISM, HostKeyBatchItem, HostKeyFetchOutcome, HostKeyFetchPolicy,
    MAX_FETCH_HOST_KEYS_PARALLELISM, SharedSchemaKey, probe_host_key,
};

use crate::config::{AdaptersConfig, Configuration};

/// J4 facade over the J1-J3 assembly. It keeps the same store, inventory, transaction
/// engine and schema registry as the local commands.
pub struct ServerCore {
    server: Arc<Server>,
    schema_server: Arc<YangContext>,
    nacm_equipements: Option<crate::nacm_equipements::NacmEquipements>,
    sources_yang: HashMap<(String, Option<String>), String>,
    /// Names of the schema modules that come from service packages (announced in the `<hello>`).
    package_modules: Vec<String>,
    /// Optional interactive CLI prompt host name (`listeners.cli.host_name` / `nom_hote`).
    cli_host_name: Option<String>,
    northbound_locks: Mutex<HashMap<nos_north::tls::Datastore, nos_north::tls::NorthboundLock>>,
    confirmations_session: Mutex<HashMap<u32, (nos_txn::tracked::IdTransaction, String)>>,
    stop_progress: std::sync::atomic::AtomicBool,
    candidate: Mutex<HashMap<DeviceId, CandidateState>>,
    /// Candidate snapshot of server-level configuration (outside devices and service instances).
    server_candidate: Mutex<Option<CandidateState>>,
    candidate_cycle: tokio::sync::Mutex<()>,
    plans_candidate: Mutex<HashMap<nos_txn::tracked::IdTransaction, Vec<DeviceId>>>,
    candidate_plan_texts: Mutex<HashMap<nos_txn::tracked::IdTransaction, String>>,
    plans_candidate_expired: Mutex<BTreeSet<nos_txn::tracked::IdTransaction>>,
    /// Server-only candidate plans (`Some(bytes)` for server config edits, `None` for
    /// rollback-annex-only candidate commits), keyed by the synthetic northbound plan identifier.
    server_config_plans: Mutex<HashMap<nos_txn::tracked::IdTransaction, Option<Vec<u8>>>>,
    cluster_node: Mutex<Option<Arc<crate::cluster::ClusterNode>>>,
    cluster_name: Mutex<String>,
    cluster_redirect_writes: std::sync::atomic::AtomicBool,
    cluster_peer_restconf: Mutex<HashMap<String, String>>,
    /// Commit queue of the `nos-lsa` operations (WP1009), started on the first call.
    lower_queue: tokio::sync::OnceCell<Arc<LowerQueue>>,
    /// Validated global commit queue settings used for ordinary and LSA lower commits.
    queue_settings: Mutex<nos_txn::commit_queue::QueueSettings>,
    ///  to item number of a top node: the idempotence of its .
    top_labels: crate::lsa_durable::DurableLabels,
    /// Serializes the  of a top node so that a label is looked up and recorded atomically.
    top_deposit_lock: tokio::sync::Mutex<()>,
    /// Direct edits of several devices handed out as one plan, by plan identifier: the wanted tree
    /// of each device, applied in one transaction.
    multi_plans:
        Mutex<HashMap<nos_txn::tracked::IdTransaction, Vec<(DeviceId, ModificationTarget)>>>,
    /// Service data wanted by the candidate (started from the running data at the first service edit).
    service_candidate: Mutex<Option<DataTree>>,
    /// Service plans handed out as `NorthPlan`s, by plan identifier.
    service_plans: Mutex<HashMap<nos_txn::tracked::IdTransaction, service_north::ServiceCommit>>,
    /// Confirmed commits of service data that wait for their confirmation, by `persist` token.
    service_confirmations: service_north::ServiceConfirmations,
    /// Service annexes (memory and data of the instances) that the candidate rollback puts back with
    /// the device configurations, in the same commit.
    rollback_annexes: Mutex<Vec<nos_store::returned::AnnexRollback>>,
    /// Pending candidate edits to `/tailf-ncs:devices/device/device-type/netconf/ned-id`.
    inventory_ned_candidate: Mutex<BTreeMap<DeviceId, Option<String>>>,
    /// Planned inventory `ned-id` updates keyed by synthetic northbound plan id.
    inventory_ned_plans:
        Mutex<HashMap<nos_txn::tracked::IdTransaction, devices_projection::InventoryNedPlan>>,
    /// Per-session private candidate datastores and CLI exclusive candidate tracking (F1).
    private_candidates: private_candidate::PrivateCandidateManager,
    /// Pending intercepted onboarding edits (`authgroups` and device `authgroup` bindings).
    onboarding_candidate: Mutex<onboarding::OnboardingCandidateState>,
    /// Planned onboarding writes keyed by synthetic northbound plan id.
    onboarding_plans: Mutex<HashMap<nos_txn::tracked::IdTransaction, onboarding::OnboardingPlan>>,
}

/// Reads back, from the service properties annexes, what the callbacks kept with their instances.
struct StoredProperties(Arc<Store>);

impl nos_services::servicepoint::PropertiesSource for StoredProperties {
    fn load(&self, instance: &str) -> Option<nos_services::servicepoint::Properties> {
        let key = format!(
            "{}{instance}",
            nos_services::memory::PROPERTIES_ANNEX_PREFIX
        );
        let bytes = self.0.read_annex(&key).ok().flatten()?;
        nos_services::servicepoint::decode_properties(&bytes)
    }
}

/// An annex written by a transaction (`None`: removed).
type AnnexWrite = (String, Option<Vec<u8>>);

#[derive(Clone)]
struct CandidateState {
    base: Option<CommitNumber>,
    tree: DataTree,
}

fn configured_commit_queue_enabled(
    config: &DataTree,
    devices: &[DeviceId],
    yaml_default: bool,
) -> bool {
    if devices.is_empty() {
        return config_value(config,
            "/tailf-ncs:devices/tailf-ncs:global-settings/tailf-ncs:commit-queue/tailf-ncs:enabled-by-default",
        ).map(|value| value == "true").unwrap_or(yaml_default);
    }
    configured_commit_queue_devices(config, devices, yaml_default).len() == devices.len()
}

fn config_value(config: &DataTree, path: &str) -> Option<String> {
    let path = nos_data::path::DataPath::parse(path).ok()?;
    config
        .browse()
        .find(|(candidate, _)| candidate == &path)
        .and_then(|(_, node)| node.value())
        .map(|value| value.canonical_form())
}

fn configured_commit_queue_devices(
    config: &DataTree,
    devices: &[DeviceId],
    yaml_default: bool,
) -> BTreeSet<DeviceId> {
    let global = config_value(config,
        "/tailf-ncs:devices/tailf-ncs:global-settings/tailf-ncs:commit-queue/tailf-ncs:enabled-by-default",
    )
    .map(|value| value == "true")
    .unwrap_or(yaml_default);
    devices.iter().filter_map(|device| {
        let enabled = global || config_value(config, &format!(
            "/tailf-ncs:devices/tailf-ncs:device[name='{}']/tailf-ncs:commit-queue/tailf-ncs:enabled",
            device.as_str()
        )).is_some_and(|value| value == "true");
        enabled.then_some(device.clone())
    }).collect()
}

impl ServerCore {
    /// Rows of the alarm table for a northbound client: only the alarms of devices that
    /// `identity` may read (NACM), most recent change first, at most `query.limit`.
    fn list_alarms_internal(
        &self,
        identity: &nos_north::tls::Identity,
        query: &nos_north::tls::AlarmQuery,
    ) -> Result<Vec<nos_north::tls::AlarmView>, NorthError> {
        use nos_devices::alarms::{AlarmFilter, AlarmSeverity};
        let severity_min = match query.severity_min.as_deref() {
            None => None,
            Some("indeterminate") => Some(AlarmSeverity::Indeterminate),
            Some("warning") => Some(AlarmSeverity::Warning),
            Some("minor") => Some(AlarmSeverity::Minor),
            Some("major") => Some(AlarmSeverity::Major),
            Some("critical") => Some(AlarmSeverity::Critical),
            Some(_) => {
                return Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Application,
                    label: nos_north::errors::ErrorLabel::InvalidValue,
                    path: None,
                    message: "unknown alarm severity".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                });
            }
        };
        let filter = AlarmFilter {
            device: query.device.clone(),
            alarm_type: None,
            severity_min,
            erased: query.active_only.then_some(false),
            xpath: None,
        };
        let mut alarms = self
            .server
            .alarm_table()
            .list_entries(filter)
            .map_err(|e| NorthError::Protocol {
                error_type: nos_north::errors::ErrorType::Application,
                label: nos_north::errors::ErrorLabel::OperationFailed,
                path: None,
                message: format!("alarm table unreadable: {e}"),
                app_tag: None,
                info: Vec::new(),
            })?;
        alarms.sort_by_key(|a| std::cmp::Reverse(a.last_change.nanos()));
        let mut readable = std::collections::HashMap::new();
        let mut rows = Vec::new();
        for alarm in alarms {
            if rows.len() >= query.limit {
                break;
            }
            let device = alarm.key.device.clone();
            let allowed = *readable.entry(device.clone()).or_insert_with(|| {
                nos_north::tls::Core::authorize(
                    self,
                    identity,
                    nos_north::tls::AccessAction::Read,
                    &nos_north::tls::NorthboundTarget::Device {
                        id: device.clone(),
                        path: nos_data::path::DataPath::root(),
                    },
                )
                .is_ok()
            });
            if !allowed {
                continue;
            }
            rows.push(nos_north::tls::AlarmView {
                device: device.to_string(),
                managed_object: alarm.key.managed_object.as_text().to_owned(),
                alarm_type: alarm.key.alarm_type.identity().to_owned(),
                specific_problem: alarm.key.specific_problem.clone(),
                severity: alarm.last_severity.name().to_owned(),
                cleared: alarm.is_erased,
                last_change: alarm.last_change.to_string(),
                text: alarm.last_text.clone(),
            });
        }
        Ok(rows)
    }

    async fn operational_queue_state_tree(
        &self,
        schema: &Arc<YangContext>,
    ) -> Result<DataTree, NorthError> {
        let mut tree = self.server.operational_state_tree(schema)?;
        self.add_commit_queue_data(&mut tree).await?;
        Ok(tree)
    }

    async fn deposit_device_transaction(
        &self,
        transaction: nos_txn::transaction::PlanTransaction,
        author: &str,
        message: &str,
        request: nos_north::tls::NorthCommitQueueOptions,
    ) -> Result<(u64, Option<nos_txn::commit_queue::TerminatedItem>), NorthError> {
        let lower = self.lower_queue().await?;
        let _serial = lower.deposit_lock.lock().await;
        let id = transaction.id.value();
        let job = LowerJob {
            author: author.to_owned(),
            message: message.to_owned(),
            targets: transaction
                .devices
                .iter()
                .filter(|device| !device.plan.is_empty())
                .map(|device| (device.sequence.device.clone(), device.plan.desired.clone()))
                .collect(),
            previous: Vec::new(),
            annexes: transaction
                .annexes
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        };
        lower.shared.save_job(id, &job).map_err(|reason| {
            lsa_denial(nos_north::errors::ErrorLabel::OperationFailed, &reason)
        })?;
        self.server
            .transactions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&transaction.id);
        let context = LowerContext(NetconfConnector::new());
        let options = nos_txn::commit_queue::QueueOptions {
            send: request.dispatch,
            mode: None,
            option_error: request.error_option,
            lock: false,
            block_the_others: false,
            synchronous_timeout: request.timeout,
            services: request.services,
        };
        match lower.queue.deposit(&context, transaction, options).await {
            Ok(nos_txn::commit_queue::Deposition::Identifier(item)) => Ok((item.0, None)),
            Ok(nos_txn::commit_queue::Deposition::Finished(item)) => Ok((item.id.0, Some(item))),
            Err(nos_txn::errors::CommitQueueError::TimeoutExceeded { id }) => Ok((id.0, None)),
            Err(error) => {
                if let Err(reason) = lower.shared.durable.delete_job(id) {
                    tracing::warn!(%reason, "a refused commit queue job could not be removed");
                }
                Err(lsa_queue_error(error))
            }
        }
    }

    fn configured_commit_queue_devices(
        &self,
        devices: &[DeviceId],
        yaml_default: bool,
    ) -> Result<BTreeSet<DeviceId>, NorthError> {
        let config = self.running_server_config_tree()?;
        Ok(configured_commit_queue_devices(
            &config,
            devices,
            yaml_default,
        ))
    }

    fn commit_queue_enabled_by_default(
        &self,
        devices: &[DeviceId],
        yaml_default: bool,
    ) -> Result<bool, NorthError> {
        let config = self.running_server_config_tree()?;
        if devices.is_empty() {
            return Ok(configured_commit_queue_enabled(
                &config,
                devices,
                yaml_default,
            ));
        }
        Ok(configured_commit_queue_enabled(
            &config,
            devices,
            yaml_default,
        ))
    }

    /// The service annexes of a candidate rollback, as writes (`None`: removal) for the transaction
    /// that commits the candidate: they land in the same commit as the device configurations (all or
    /// nothing). An annex that changed since the rollback was prepared (a service commit came in
    /// between) makes the candidate stale, like a device configuration that moved.
    fn rollback_annex_writes(&self) -> Result<Vec<AnnexWrite>, NorthError> {
        let annexes = self
            .rollback_annexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut writes = Vec::with_capacity(annexes.len());
        for annex in annexes {
            let held = self
                .server
                .store
                .read_annex(&annex.key)
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            if held != annex.current {
                return Err(candidate_expired_error());
            }
            writes.push((annex.key, annex.target));
        }
        Ok(writes)
    }

    /// Signals an orderly shutdown so that closing the sessions keeps the confirmed commits.
    pub fn mark_stop(&self) {
        self.stop_progress.store(true, Ordering::SeqCst);
    }

    /// Builds the gate facade from the already-open server.
    pub fn new(server: Arc<Server>, schema_server: Arc<YangContext>) -> Self {
        Self::with_sources(server, schema_server, HashMap::new())
    }

    /// Builds the core with the YANG files known to the startup loader.
    pub fn with_sources(
        server: Arc<Server>,
        schema_server: Arc<YangContext>,
        sources_yang: HashMap<(String, Option<String>), String>,
    ) -> Self {
        let store = Arc::clone(&server.store);
        *server
            .kicker_schema
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&schema_server));
        if let Some(adapters) = server.adapters.as_ref() {
            let weak_server = Arc::downgrade(&server);
            adapters.event_sink.set_kicker_handler(Arc::new(
                move |device, sequence, kind, payload| {
                    let Some(server) = weak_server.upgrade() else {
                        return;
                    };
                    let device = device.clone();
                    let kind = kind.to_owned();
                    let payload = payload.to_owned();
                    tokio::spawn(async move {
                        server
                            .dispatch_notification_kickers(&device, sequence, &kind, &payload)
                            .await;
                    });
                },
            ));
        }
        if let Ok(mut receiver) = server.table_alarms.subscribe()
            && tokio::runtime::Handle::try_current().is_ok()
        {
            let alarms = Arc::downgrade(&server.table_alarms);
            let weak_server = Arc::downgrade(&server);
            let schema = Arc::clone(&schema_server);
            tokio::spawn(async move {
                let Some(table) = alarms.upgrade() else {
                    return;
                };
                let Ok(initial) = table.snapshot() else {
                    tracing::warn!("cannot read initial alarm state for operational subscribers");
                    return;
                };
                drop(table);
                let mut before = match operational_alarm_tree(&schema, &initial.alarms) {
                    Ok(tree) => tree,
                    Err(error) => {
                        tracing::warn!(%error, "cannot build initial alarm state for operational subscribers");
                        return;
                    }
                };
                while receiver.receive().await.is_some() {
                    let Some(table) = alarms.upgrade() else {
                        return;
                    };
                    let Ok(snapshot) = table.snapshot() else {
                        tracing::warn!("cannot read alarm state for operational subscribers");
                        continue;
                    };
                    drop(table);
                    let after = match operational_alarm_tree(&schema, &snapshot.alarms) {
                        Ok(tree) => tree,
                        Err(error) => {
                            tracing::warn!(%error, "cannot build alarm state for operational subscribers");
                            continue;
                        }
                    };
                    if let Some(server) = weak_server.upgrade() {
                        server.publish_operational_changes(
                            &before,
                            &after,
                            format!("alarm-{}", snapshot.last_number),
                        );
                    } else {
                        return;
                    }
                    before = after;
                }
            });
        }
        let mut default_package_modules = vec!["nos-kickers".to_owned()];
        if schema_server.module_ref("nos-resource-manager").is_some() {
            default_package_modules.push("nos-resource-manager".to_owned());
        }
        if schema_server.module_ref("nos-onboarding").is_some() {
            default_package_modules.push("nos-onboarding".to_owned());
        }
        if schema_server.module_ref("nos-cluster").is_some() {
            default_package_modules.push("nos-cluster".to_owned());
        }
        Self {
            server,
            schema_server,
            nacm_equipements: None,
            sources_yang,
            package_modules: default_package_modules,
            cli_host_name: None,
            northbound_locks: Mutex::new(HashMap::new()),
            confirmations_session: Mutex::new(HashMap::new()),
            stop_progress: std::sync::atomic::AtomicBool::new(false),
            candidate: Mutex::new(HashMap::new()),
            server_candidate: Mutex::new(None),
            candidate_cycle: tokio::sync::Mutex::new(()),
            plans_candidate: Mutex::new(HashMap::new()),
            candidate_plan_texts: Mutex::new(HashMap::new()),
            plans_candidate_expired: Mutex::new(BTreeSet::new()),
            server_config_plans: Mutex::new(HashMap::new()),
            cluster_node: Mutex::new(None),
            cluster_name: Mutex::new(String::new()),
            cluster_redirect_writes: std::sync::atomic::AtomicBool::new(false),
            cluster_peer_restconf: Mutex::new(HashMap::new()),
            lower_queue: tokio::sync::OnceCell::new(),
            queue_settings: Mutex::new(nos_txn::commit_queue::QueueSettings::default()),
            top_labels: crate::lsa_durable::DurableLabels::new(
                store,
                crate::lsa_durable::TOP_SPACE,
            ),
            top_deposit_lock: tokio::sync::Mutex::new(()),
            multi_plans: Mutex::new(HashMap::new()),
            service_candidate: Mutex::new(None),
            service_plans: Mutex::new(HashMap::new()),
            service_confirmations: Arc::new(Mutex::new(HashMap::new())),
            rollback_annexes: Mutex::new(Vec::new()),
            inventory_ned_candidate: Mutex::new(BTreeMap::new()),
            inventory_ned_plans: Mutex::new(HashMap::new()),
            private_candidates: private_candidate::PrivateCandidateManager::default(),
            onboarding_candidate: Mutex::new(onboarding::OnboardingCandidateState::default()),
            onboarding_plans: Mutex::new(HashMap::new()),
        }
    }

    /// Applies the validated global settings before the local commit queue is opened.
    pub fn with_commit_queue_settings(
        mut self,
        settings: nos_txn::commit_queue::QueueSettings,
    ) -> Self {
        *self
            .queue_settings
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner) = settings;
        self
    }

    /// Names the modules of the schema that the service packages brought: they are announced in the
    /// NETCONF `<hello>`.
    pub fn with_package_modules(mut self, modules: Vec<String>) -> Self {
        self.package_modules = modules;
        for builtin in ["nos-kickers", "nos-resource-manager"] {
            if !self.package_modules.iter().any(|module| module == builtin) {
                self.package_modules.push(builtin.to_owned());
            }
        }
        if self.schema_server.module_ref("nos-cluster").is_some()
            && !self
                .package_modules
                .iter()
                .any(|module| module == "nos-cluster")
        {
            self.package_modules.push("nos-cluster".to_owned());
        }
        self
    }

    /// Attaches the NACM policy of the device commands.
    pub fn avec_nacm_equipements(mut self, nacm: crate::nacm_equipements::NacmEquipements) -> Self {
        self.nacm_equipements = Some(nacm);
        self
    }

    /// Configures the interactive CLI prompt host name (`listeners.cli.host_name` / `nom_hote`).
    pub fn with_cli_host_name(mut self, host_name: Option<String>) -> Self {
        self.cli_host_name = host_name;
        self
    }

    /// Attaches the Raft node before the northbound gates are opened.
    pub fn attach_cluster(&self, node: Arc<crate::cluster::ClusterNode>) {
        self.server.attach_cluster_node(Arc::clone(&node));
        *self
            .cluster_node
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(node);
    }

    /// Attaches the Raft node and spawns a background demotion listener that purges uncommitted
    /// candidate edits and northbound locks whenever this node transitions to follower.
    pub fn attach_cluster_arc(self: &Arc<Self>, node: Arc<crate::cluster::ClusterNode>) {
        self.attach_cluster(Arc::clone(&node));
        if tokio::runtime::Handle::try_current().is_ok()
            && let Ok(mut rx) = node.subscribe_events()
        {
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(nos_store::replication::ClusterEvent::BecomesFollower { .. }) => {
                            let Some(core) = weak.upgrade() else {
                                break;
                            };
                            core.purge_uncommitted_candidates();
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if weak.strong_count() == 0 {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        }
    }

    /// Returns the attached Raft cluster node, if configured.
    pub fn cluster_node(&self) -> Option<Arc<crate::cluster::ClusterNode>> {
        self.cluster_node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Clears uncommitted RAM candidate datastores, prepared plans, and northbound locks.
    pub fn purge_uncommitted_candidates(&self) {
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
        *self
            .service_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.inventory_ned_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.rollback_annexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.northbound_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.multi_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.service_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.invalidate_candidate_plans();
    }

    /// Configures the cluster name and optional RESTCONF `307 Temporary Redirect` policy for
    /// Follower write requests (`redirect_writes` + per-member `advertise_restconf` base URLs).
    pub fn set_cluster_redirect_policy(
        &self,
        cluster_name: String,
        redirect_writes: bool,
        peer_restconf: HashMap<String, String>,
    ) {
        *self
            .cluster_name
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = cluster_name;
        self.cluster_redirect_writes
            .store(redirect_writes, Ordering::Release);
        *self
            .cluster_peer_restconf
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = peer_restconf;
    }

    fn enrich_cluster_redirect_error(&self, error: NorthError) -> NorthError {
        if !self.cluster_redirect_writes.load(Ordering::Acquire) {
            return error;
        }
        let NorthError::Protocol {
            error_type,
            label,
            path,
            message,
            app_tag: Some(tag),
            mut info,
        } = error
        else {
            return error;
        };
        if tag != "not-leader" {
            return NorthError::Protocol {
                error_type,
                label,
                path,
                message,
                app_tag: Some(tag),
                info,
            };
        }
        if info.iter().any(|(k, _)| k == "redirect-base") {
            return NorthError::Protocol {
                error_type,
                label,
                path,
                message,
                app_tag: Some(tag),
                info,
            };
        }
        let map = self
            .cluster_peer_restconf
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut redirect_url = info
            .iter()
            .find(|(k, _)| k == "leader")
            .and_then(|(_, leader)| map.get(leader).cloned());
        if redirect_url.is_none()
            && let Some(node) = self.cluster_node()
            && let Some(leader) = node.status().leader
        {
            redirect_url = map
                .get(&leader.id.to_string())
                .or_else(|| map.get(&leader.address))
                .cloned();
        }
        if let Some(url) = redirect_url {
            info.push(("redirect-base".to_owned(), url));
        }
        NorthError::Protocol {
            error_type,
            label,
            path,
            message,
            app_tag: Some(tag),
            info,
        }
    }

    fn keep_cluster_write(&self) -> Result<(), NorthError> {
        let node = self
            .cluster_node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let outcome = refuse_if_follower(node.as_deref())
            .map_err(|err| self.enrich_cluster_redirect_error(err));
        if outcome.is_err() {
            self.purge_uncommitted_candidates();
        }
        outcome
    }

    /// What a client may see of a tree it read: the leaves its NACM rules hide are removed
    /// (RFC 8341 §3.2.4), then the sensitive leaves of the model (hashes, secrets).
    fn guard_read(
        &self,
        identity: &nos_north::tls::Identity,
        target: &nos_north::tls::NorthboundTarget,
        tree: DataTree,
    ) -> DataTree {
        let tree = match &self.nacm_equipements {
            Some(nacm) => nacm.filter_read(identity, target, tree),
            None => tree,
        };
        nos_north::sensitive::mask_tree(tree)
    }

    fn observe_nacm_listener(&self, identity: &nos_north::tls::Identity) {
        crate::observability::observe_nacm_denial(match identity.listener {
            nos_north::tls::Listener::Restconf => "restconf",
            nos_north::tls::Listener::Netconf => "netconf",
            nos_north::tls::Listener::JsonRpc => "jsonrpc",
            nos_north::tls::Listener::Cli => "cli",
            nos_north::tls::Listener::Mcp => "mcp",
        });
    }

    fn authorize_single_node_change(
        &self,
        identity: &nos_north::tls::Identity,
        device: Option<&DeviceId>,
        path: &nos_data::path::DataPath,
        access: nos_north::nacm::AccessType,
        schema: &YangContext,
    ) -> Result<(), NorthError> {
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(());
        };
        nacm.authorize_node_change(identity, device, path, access, Some(schema))
            .inspect_err(|_| self.observe_nacm_listener(identity))
    }

    fn authorize_diff_changes(
        &self,
        identity: &nos_north::tls::Identity,
        device: Option<&DeviceId>,
        before: &DataTree,
        after: &DataTree,
    ) -> Result<bool, NorthError> {
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(false);
        };
        if !nacm.is_active() || nacm.is_admin_user(identity) {
            return Ok(false);
        }
        let schema = after.schema();
        let difference =
            nos_data::diff::diff(before, after).map_err(|e| NorthError::Data(Box::new(e)))?;
        if difference.is_empty() {
            return Ok(false);
        }
        fn collect_subtree(
            view: nos_data::tree::NodeView<'_>,
            access: nos_north::nacm::AccessType,
            out: &mut Vec<(nos_data::path::DataPath, nos_north::nacm::AccessType)>,
        ) {
            let children = view.children();
            let is_np = matches!(
                view.schema().kind(),
                nos_yang::schema::NodeKind::Container { presence: false }
            ) && !children.is_empty();
            if !is_np && !view.schema().is_key() {
                out.push((view.path().clone(), access));
            }
            for child in children {
                collect_subtree(child, access, out);
            }
        }
        let mut checks = Vec::new();
        for change in difference.changes() {
            match &change.kind {
                nos_data::diff::ChangeKind::Created { content, .. } => {
                    collect_subtree(
                        content.view(),
                        nos_north::nacm::AccessType::Create,
                        &mut checks,
                    );
                }
                nos_data::diff::ChangeKind::Deleted { old, .. } => {
                    collect_subtree(old.view(), nos_north::nacm::AccessType::Delete, &mut checks);
                }
                nos_data::diff::ChangeKind::ModifiedValue { .. }
                | nos_data::diff::ChangeKind::Moved { .. } => {
                    checks.push((change.path.clone(), nos_north::nacm::AccessType::Update));
                }
            }
        }
        for (path, access) in checks {
            self.authorize_single_node_change(identity, device, &path, access, schema)?;
        }
        Ok(true)
    }

    fn collect_edition_checks(
        schema: &YangContext,
        base_tree: Option<&DataTree>,
        _parent: &nos_data::path::DataPath,
        node: &nos_data::merge::NodeEdition,
        out: &mut Vec<(nos_data::path::DataPath, nos_north::nacm::AccessType)>,
    ) {
        let Ok((_, node_schema)) = node.path.resolve(schema) else {
            return;
        };
        let path = &node.path;
        let non_key_children: Vec<_> = node
            .children
            .iter()
            .filter(|child| child.path.resolve(schema).is_ok_and(|(_, cs)| !cs.is_key()))
            .collect();
        let is_enclosing_np = matches!(
            node_schema.kind(),
            nos_yang::schema::NodeKind::Container { presence: false }
        ) && !non_key_children.is_empty()
            && node.operation.is_none();
        if !node_schema.is_key()
            && !is_enclosing_np
            && (node.operation.is_some() || node.value.is_some() || non_key_children.is_empty())
        {
            let existed = base_tree.is_some_and(|t| t.obtain(path).is_some());
            let access = match node.operation {
                Some(nos_data::merge::OperationKind::Creation) => {
                    nos_north::nacm::AccessType::Create
                }
                Some(
                    nos_data::merge::OperationKind::Erasure
                    | nos_data::merge::OperationKind::Removal,
                ) => nos_north::nacm::AccessType::Delete,
                Some(
                    nos_data::merge::OperationKind::Replacement
                    | nos_data::merge::OperationKind::Merge,
                )
                | None => {
                    if existed {
                        nos_north::nacm::AccessType::Update
                    } else {
                        nos_north::nacm::AccessType::Create
                    }
                }
            };
            out.push((path.clone(), access));
        }
        for child in non_key_children {
            Self::collect_edition_checks(schema, base_tree, path, child, out);
        }
    }

    async fn authorize_modifications(
        &self,
        identity: &nos_north::tls::Identity,
        datastore: nos_north::tls::Datastore,
        modifications: &[nos_north::tls::NorthboundModification],
    ) -> Result<(), NorthError> {
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(());
        };
        if !nacm.is_active() || nacm.is_admin_user(identity) {
            return Ok(());
        }
        for modification in modifications {
            let target = match &modification.device {
                Some(id) => nos_north::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path: nos_data::path::DataPath::root(),
                },
                None => nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            };
            let base_tree = match self
                .read_config_unmasked(
                    identity.session,
                    datastore,
                    &target,
                    nos_north::tls::ReadVersion::Current,
                )
                .await
            {
                Ok(tree) => tree,
                Err(_) => {
                    if !nacm.may_write_any_descendant(identity, &target) {
                        self.observe_nacm_listener(identity);
                        return Err(NorthError::Protocol {
                            error_type: nos_north::errors::ErrorType::Application,
                            label: nos_north::errors::ErrorLabel::AccessDenied,
                            path: None,
                            message: "access denied".to_owned(),
                            app_tag: None,
                            info: Vec::new(),
                        });
                    }
                    None
                }
            };
            match &modification.target {
                ModificationTarget::Edition(ed) => {
                    let mut checks = Vec::new();
                    for root in &ed.roots {
                        Self::collect_edition_checks(
                            &ed.schema,
                            base_tree.as_ref(),
                            &nos_data::path::DataPath::root(),
                            root,
                            &mut checks,
                        );
                    }
                    for (path, access) in &checks {
                        self.authorize_single_node_change(
                            identity,
                            modification.device.as_ref(),
                            path,
                            *access,
                            &ed.schema,
                        )?;
                    }
                    if let Some(prior) = base_tree {
                        let converted = if ed.fingerprint_schema() == prior.fingerprint_schema() {
                            ed.clone()
                        } else {
                            nos_data::merge::Edition {
                                schema: Arc::clone(prior.schema()),
                                roots: ed.roots.clone(),
                            }
                        };
                        let mut after = prior.clone();
                        if nos_data::merge::apply_edition(
                            &mut after,
                            &converted,
                            nos_data::merge::DefaultOperation::Merge,
                        )
                        .is_ok()
                        {
                            let _ = self.authorize_diff_changes(
                                identity,
                                modification.device.as_ref(),
                                &prior,
                                &after,
                            )?;
                        }
                    }
                }
                ModificationTarget::Wanted(wanted) => {
                    let prior =
                        base_tree.unwrap_or_else(|| DataTree::new(Arc::clone(wanted.schema())));
                    let changed = self.authorize_diff_changes(
                        identity,
                        modification.device.as_ref(),
                        &prior,
                        wanted,
                    )?;
                    if !changed && !nacm.may_write_any_descendant(identity, &target) {
                        self.observe_nacm_listener(identity);
                        return Err(NorthError::Protocol {
                            error_type: nos_north::errors::ErrorType::Application,
                            label: nos_north::errors::ErrorLabel::AccessDenied,
                            path: None,
                            message: "access denied".to_owned(),
                            app_tag: None,
                            info: Vec::new(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    async fn authorize_candidate_commit(
        &self,
        identity: &nos_north::tls::Identity,
    ) -> Result<(), NorthError> {
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(());
        };
        if !nacm.is_active() || nacm.is_admin_user(identity) {
            return Ok(());
        }
        let candidates: Vec<(DeviceId, DataTree)> = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, state)| (id.clone(), state.tree.clone()))
            .collect();
        for (id, tree) in &candidates {
            let prior = self
                .server
                .read_config(id, None)
                .await?
                .unwrap_or_else(|| DataTree::new(Arc::clone(tree.schema())));
            let _ = self.authorize_diff_changes(identity, Some(id), &prior, tree)?;
        }
        let server_candidate = self
            .server_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|s| s.tree.clone());
        if let Some(after) = server_candidate {
            let before = self.running_server_config_tree()?;
            let _ = self.authorize_diff_changes(identity, None, &before, &after)?;
        }
        let service_candidate = self
            .service_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(after) = service_candidate {
            let mut before = DataTree::new(Arc::clone(&self.schema_server));
            self.add_service_data(&mut before, false)?;
            let _ = self.authorize_diff_changes(identity, None, &before, &after)?;
        }
        let has_rollback_annexes = !self
            .rollback_annexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        if has_rollback_annexes {
            nos_north::tls::Core::authorize(
                self,
                identity,
                nos_north::tls::AccessAction::Write,
                &nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            )?;
        }
        Ok(())
    }

    async fn authorize_rollback(
        &self,
        identity: &nos_north::tls::Identity,
        prepared: &nos_store::returned::PrepareReturn,
        has_annexes: bool,
    ) -> Result<(), NorthError> {
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(());
        };
        if !nacm.is_active() || nacm.is_admin_user(identity) {
            return Ok(());
        }
        for rollback in &prepared.devices {
            let prior = self
                .server
                .read_config(&rollback.device, None)
                .await?
                .unwrap_or_else(|| DataTree::new(Arc::clone(rollback.target.schema())));
            let _ = self.authorize_diff_changes(
                identity,
                Some(&rollback.device),
                &prior,
                &rollback.target,
            )?;
        }
        if has_annexes {
            nos_north::tls::Core::authorize(
                self,
                identity,
                nos_north::tls::AccessAction::Write,
                &nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            )?;
        }
        Ok(())
    }

    fn authorize_lsa_device_target(
        &self,
        identity: &nos_north::tls::Identity,
        id: &DeviceId,
        action: nos_north::tls::LsaAction,
    ) -> Result<(), NorthError> {
        if let Some(nacm) = &self.nacm_equipements {
            let dev_req = match action {
                nos_north::tls::LsaAction::SyncFrom => {
                    nos_north::tls::DeviceRequest::SyncFrom(id.clone())
                }
                nos_north::tls::LsaAction::CheckSync => {
                    nos_north::tls::DeviceRequest::CheckSync(id.clone())
                }
                nos_north::tls::LsaAction::CompareConfig => {
                    nos_north::tls::DeviceRequest::CompareConfig(id.clone())
                }
            };
            nacm.authorize(identity, &dev_req)
                .inspect_err(|_| self.observe_nacm_listener(identity))?;
        }
        let target = nos_north::tls::NorthboundTarget::Device {
            id: id.clone(),
            path: nos_data::path::DataPath::root(),
        };
        nos_north::tls::Core::authorize(self, identity, action.access(), &target)
    }

    async fn sanitized_drift_report(
        &self,
        identity: &nos_north::tls::Identity,
        id: &DeviceId,
        report: DriftReport,
    ) -> Result<DriftReport, NorthError> {
        if report.difference.is_empty() {
            return Ok(report);
        }
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(report);
        };
        if !nacm.is_active() || nacm.is_admin_user(identity) {
            return Ok(report);
        }
        let schema = Arc::clone(report.difference.schema());
        let stored = self
            .server
            .read_config(id, None)
            .await?
            .unwrap_or_else(|| DataTree::new(Arc::clone(&schema)));
        let defaults_mode = self
            .server
            .device_and_profile(id)
            .ok()
            .and_then(|(eq, profile)| {
                if adapter_settings(&profile).is_some() {
                    Some(adapter_effective_settings(&profile).defaults_mode)
                } else {
                    self.server
                        .profile_for_device(&eq, &profile)
                        .ok()
                        .and_then(|eff| eq.offline_settings(&eff).ok())
                        .map(|s| s.defaults_mode)
                }
            })
            .unwrap_or(nos_data::defaults::DefaultMode::Reduce);
        let norm_stored = if defaults_mode == nos_data::defaults::DefaultMode::Explicit {
            nos_data::defaults::explicit_form(&stored)
        } else {
            nos_data::defaults::reduced_form(&stored)
        };
        let mut norm_live = norm_stored.clone();
        if nos_data::diff::apply(&mut norm_live, &report.difference).is_err() {
            let mut raw_live = stored.clone();
            if nos_data::diff::apply(&mut raw_live, &report.difference).is_err() {
                return Ok(DriftReport {
                    state: report.state,
                    difference: nos_data::diff::Difference::empty(schema),
                    version_reference: report.version_reference,
                });
            }
            let target = nos_north::tls::NorthboundTarget::Device {
                id: id.clone(),
                path: nos_data::path::DataPath::root(),
            };
            let f_stored = nacm.filter_read(identity, &target, stored);
            let f_live = nacm.filter_read(identity, &target, raw_live);
            let difference = nos_data::diff::diff(&f_stored, &f_live)
                .map_err(|e| NorthError::Data(Box::new(e)))?;
            return Ok(DriftReport {
                state: report.state,
                difference,
                version_reference: report.version_reference,
            });
        }
        let target = nos_north::tls::NorthboundTarget::Device {
            id: id.clone(),
            path: nos_data::path::DataPath::root(),
        };
        let filtered_stored = nacm.filter_read(identity, &target, norm_stored);
        let filtered_live = nacm.filter_read(identity, &target, norm_live);
        let difference = nos_data::diff::diff(&filtered_stored, &filtered_live)
            .map_err(|e| NorthError::Data(Box::new(e)))?;
        Ok(DriftReport {
            state: report.state,
            difference,
            version_reference: report.version_reference,
        })
    }

    async fn sanitized_drift_text(
        &self,
        identity: &nos_north::tls::Identity,
        id: &DeviceId,
        report: &DriftReport,
    ) -> Result<String, NorthError> {
        let filtered = self
            .sanitized_drift_report(identity, id, report.clone())
            .await?;
        let mut secrets = BTreeSet::new();
        nos_north::sensitive::difference_secrets(
            &filtered.difference,
            filtered.difference.schema(),
            &mut secrets,
        );
        Ok(nos_north::sensitive::mask_values(filtered.text(), secrets))
    }

    async fn validate_northbound_confirmation(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> Result<Option<u32>, NorthError> {
        let states = self.server.transaction_states().await?;
        let waiting: Vec<_> = states
            .into_iter()
            .filter(|s| matches!(s.state, nos_txn::confirmed::ConfirmationState::Waiting))
            .collect();
        if waiting.is_empty() {
            return Ok(None);
        }
        let session_map = self
            .confirmations_session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match persist_id {
            Some(given) => {
                if let Some(found) = waiting.iter().find(|s| s.brand.token == given) {
                    if session_map.values().any(|(id, _)| *id == found.brand.id) {
                        return Err(NorthError::Protocol {
                            error_type: nos_north::errors::ErrorType::Protocol,
                            label: nos_north::errors::ErrorLabel::InvalidValue,
                            path: None,
                            message: "the confirmed commit has no persist".to_owned(),
                            app_tag: None,
                            info: Vec::new(),
                        });
                    }
                    return Ok(None);
                }
                let all_session_bound = waiting
                    .iter()
                    .all(|s| session_map.values().any(|(id, _)| *id == s.brand.id));
                let message = if all_session_bound {
                    "the confirmed commit has no persist"
                } else {
                    "persist-id incorrect"
                };
                Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Protocol,
                    label: nos_north::errors::ErrorLabel::InvalidValue,
                    path: None,
                    message: message.to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            }
            None => {
                // A caller without a session (RESTCONF, internal) keeps the historical behaviour:
                // its confirmed commits are not session-bound.
                let Some(caller_slot) = identity.session else {
                    return Ok(None);
                };
                if let Some((tx_id, owner_user)) = session_map.get(&caller_slot)
                    && owner_user == &identity.name
                    && waiting.iter().any(|s| s.brand.id == *tx_id)
                {
                    return Ok(Some(caller_slot));
                }
                let has_persistent = waiting
                    .iter()
                    .any(|s| !session_map.values().any(|(id, _)| *id == s.brand.id));
                if has_persistent {
                    return Err(NorthError::Protocol {
                        error_type: nos_north::errors::ErrorType::Protocol,
                        label: nos_north::errors::ErrorLabel::InvalidValue,
                        path: None,
                        message:
                            "persist-id required to confirm or cancel a persistent confirmed commit"
                                .to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    });
                }
                Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Application,
                    label: nos_north::errors::ErrorLabel::OperationFailed,
                    path: None,
                    message: "only the session of the confirmed commit can confirm or cancel it"
                        .to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            }
        }
    }

    async fn execute_adapter_action(
        &self,
        device: Option<&DeviceId>,
        entry: &nos_data::codec_json::OperationTree,
    ) -> Result<Option<Option<nos_data::codec_json::OperationTree>>, NorthError> {
        let Some(dev_id) = device else {
            return Ok(None);
        };
        let (eq, ref profile) = self
            .server
            .device_and_profile(dev_id)
            .map_err(NorthError::Device)?;
        let Some(adapter) = self
            .server
            .adapter_of(&eq, profile)
            .map_err(NorthError::Device)?
        else {
            return Ok(None);
        };
        let schema_path = nos_data::path::DataPath::from_steps(
            entry
                .operation
                .steps()
                .iter()
                .map(|s| {
                    nos_data::path::Step::new_value(
                        s.module.as_deref(),
                        &s.name,
                        nos_data::path::Predicate::NoneValue,
                    )
                })
                .collect(),
        );
        let Ok(op_node) = adapter.schema.node(&schema_path.to_string()) else {
            return Ok(None);
        };
        if !matches!(
            op_node.kind(),
            nos_yang::schema::NodeKind::Rpc | nos_yang::schema::NodeKind::Action
        ) {
            return Ok(None);
        }
        let backend = self.server.adapter_backend(&adapter, dev_id).await?;
        let input_json = if entry.nodes.is_empty() {
            "{}".to_owned()
        } else {
            nos_data::codec_json::encoder_operation_json(
                entry,
                &nos_data::codec_json::JsonEncodingOptions::default(),
            )
            .map_err(|e| NorthError::Data(Box::new(e)))?
        };
        let path_str = entry.operation.to_string();
        let output_json = backend
            .action(dev_id.as_str(), &path_str, &input_json)
            .await
            .map_err(|err| self.server.adapter_failed(&adapter, dev_id, err))?;
        let trimmed = output_json.trim();
        let has_output_schema = op_node
            .children()
            .into_iter()
            .any(|n| n.kind() == nos_yang::schema::NodeKind::Output);
        if trimmed.is_empty() || trimmed == "{}" || !has_output_schema {
            return Ok(Some(None));
        }
        let decode_opts = nos_data::codec_json::JsonDecodingOptions {
            scope: nos_data::validation::Scope::All,
            ..nos_data::codec_json::JsonDecodingOptions::default()
        };
        let ctx =
            nos_data::codec_json::JsonDecodingContext::OperationOutput(entry.operation.clone());
        match nos_data::codec_json::decoder_operation_json(
            &entry.schema,
            trimmed.as_bytes(),
            &ctx,
            &decode_opts,
        ) {
            Ok(out_tree) => Ok(Some(Some(out_tree))),
            Err(_) => {
                let wrapped = format!(r#"{{"{}:output":{trimmed}}}"#, op_node.module());
                let out_tree = nos_data::codec_json::decoder_operation_json(
                    &entry.schema,
                    wrapped.as_bytes(),
                    &ctx,
                    &decode_opts,
                )
                .map_err(|e| NorthError::Data(Box::new(e)))?;
                Ok(Some(Some(out_tree)))
            }
        }
    }

    async fn execute_python_action(
        &self,
        identity: &nos_north::tls::Identity,
        entry: &nos_data::codec_json::OperationTree,
    ) -> Result<Option<Option<nos_data::codec_json::OperationTree>>, NorthError> {
        let Some(bridge) = self
            .server
            .bridge_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Ok(None);
        };
        let schema_path = nos_data::path::DataPath::from_steps(
            entry
                .operation
                .steps()
                .iter()
                .map(|s| {
                    nos_data::path::Step::new_value(
                        s.module.as_deref(),
                        &s.name,
                        nos_data::path::Predicate::NoneValue,
                    )
                })
                .collect(),
        );
        let Ok(op_node) = entry.schema.node(&schema_path.to_string()) else {
            return Ok(None);
        };
        let Some(point) = op_node
            .extensions()
            .into_iter()
            .find(|ext| ext.name() == "actionpoint")
            .and_then(|ext| ext.argument().map(str::to_owned))
        else {
            return Ok(None);
        };
        fn flatten_inputs(
            schema: &YangContext,
            prefix: &str,
            nodes: &[nos_data::codec_json::NodeOperation],
            out: &mut Vec<nos_compat::python_bridge::ActionParam>,
        ) {
            let mut idx = 0usize;
            while idx < nodes.len() {
                match &nodes[idx] {
                    nos_data::codec_json::NodeOperation::Leaf { node, value } => {
                        if let Some(ns) = schema.node_by_id(*node) {
                            let rel = if prefix.is_empty() {
                                ns.name().to_owned()
                            } else {
                                format!("{prefix}/{}", ns.name())
                            };
                            out.push(nos_compat::python_bridge::ActionParam::leaf(
                                rel,
                                value.canonical_form(),
                            ));
                        }
                        idx += 1;
                    }
                    nos_data::codec_json::NodeOperation::ListLeaf { node, value } => {
                        let mut values = vec![value.canonical_form()];
                        let mut next = idx + 1;
                        while next < nodes.len() {
                            if let nos_data::codec_json::NodeOperation::ListLeaf {
                                node: other,
                                value: other_val,
                            } = &nodes[next]
                                && other == node
                            {
                                values.push(other_val.canonical_form());
                                next += 1;
                            } else {
                                break;
                            }
                        }
                        if let Some(ns) = schema.node_by_id(*node) {
                            let rel = if prefix.is_empty() {
                                ns.name().to_owned()
                            } else {
                                format!("{prefix}/{}", ns.name())
                            };
                            out.push(nos_compat::python_bridge::ActionParam::leaf_list(
                                rel, values,
                            ));
                        }
                        idx = next;
                    }
                    nos_data::codec_json::NodeOperation::Container { node, children } => {
                        if let Some(ns) = schema.node_by_id(*node) {
                            let sub = if prefix.is_empty() {
                                ns.name().to_owned()
                            } else {
                                format!("{prefix}/{}", ns.name())
                            };
                            flatten_inputs(schema, &sub, children, out);
                        }
                        idx += 1;
                    }
                    nos_data::codec_json::NodeOperation::List {
                        node,
                        keys,
                        children,
                    } => {
                        if let Some(ns) = schema.node_by_id(*node) {
                            let mut preds = String::new();
                            for (k_id, k_val) in keys {
                                if let Some(ks) = schema.node_by_id(*k_id) {
                                    preds.push_str(&format!(
                                        "[{}='{}']",
                                        ks.name(),
                                        k_val.canonical_form()
                                    ));
                                }
                            }
                            let base = format!("{}{preds}", ns.name());
                            let sub = if prefix.is_empty() {
                                base
                            } else {
                                format!("{prefix}/{base}")
                            };
                            flatten_inputs(schema, &sub, children, out);
                        }
                        idx += 1;
                    }
                }
            }
        }
        let mut inputs = Vec::new();
        flatten_inputs(&entry.schema, "", &entry.nodes, &mut inputs);
        let steps = entry.operation.steps();
        let keypath = if steps.len() <= 1 {
            "/".to_owned()
        } else {
            nos_data::path::DataPath::from_steps(steps[..steps.len() - 1].to_vec()).to_string()
        };
        let req = nos_compat::python_bridge::ActionRequest {
            point,
            name: op_node.name().to_owned(),
            keypath,
            username: identity.name.clone(),
            usid: u64::from(identity.session.unwrap_or(0)),
            user_context: identity.listener.name().to_owned(),
            inputs,
            access: None,
            traceparent: None,
            timeout: None,
        };
        let action_res = bridge
            .invoke_action(req)
            .await
            .map_err(|err| NorthError::Protocol {
                error_type: nos_north::errors::ErrorType::Application,
                label: nos_north::errors::ErrorLabel::OperationFailed,
                path: None,
                message: format!("Python action failed: {err}"),
                app_tag: None,
                info: Vec::new(),
            })?;
        let Some(output_schema) = op_node
            .children()
            .into_iter()
            .find(|n| n.kind() == nos_yang::schema::NodeKind::Output)
        else {
            return Ok(Some(None));
        };
        if action_res.outputs.is_empty() {
            return Ok(Some(None));
        }
        fn insert_output_param(
            parent_schema: nos_yang::schema::NodeSchema<'_>,
            segments: &[&str],
            param: &nos_compat::python_bridge::ActionParam,
            nodes: &mut Vec<nos_data::codec_json::NodeOperation>,
        ) -> Result<(), NorthError> {
            let Some((&head, tail)) = segments.split_first() else {
                return Ok(());
            };
            let local = head
                .split_once('[')
                .map_or(head, |(name, _)| name)
                .rsplit_once(':')
                .map_or(head.split_once('[').map_or(head, |(n, _)| n), |(_, n)| n);
            let Some(child) = parent_schema
                .children_data()
                .into_iter()
                .find(|c| c.name() == local)
            else {
                return Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Application,
                    label: nos_north::errors::ErrorLabel::OperationFailed,
                    path: None,
                    message: format!("unknown Python action output field '{local}'"),
                    app_tag: None,
                    info: Vec::new(),
                });
            };
            if tail.is_empty() {
                if param.is_leaf_list {
                    for item in &param.values {
                        let dv = nos_data::value::DataValue::from_lexical(child, item)
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                        nodes.push(nos_data::codec_json::NodeOperation::ListLeaf {
                            node: child.id(),
                            value: dv,
                        });
                    }
                } else if let Some(val_str) = &param.value {
                    let dv = nos_data::value::DataValue::from_lexical(child, val_str)
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                    nodes.push(nos_data::codec_json::NodeOperation::Leaf {
                        node: child.id(),
                        value: dv,
                    });
                }
                return Ok(());
            }
            if matches!(child.kind(), nos_yang::schema::NodeKind::Container { .. }) {
                let pos = nodes.iter().position(|n| {
                    matches!(
                        n,
                        nos_data::codec_json::NodeOperation::Container { node, .. } if *node == child.id()
                    )
                });
                let idx = match pos {
                    Some(i) => i,
                    None => {
                        nodes.push(nos_data::codec_json::NodeOperation::Container {
                            node: child.id(),
                            children: Vec::new(),
                        });
                        nodes.len() - 1
                    }
                };
                if let nos_data::codec_json::NodeOperation::Container { children, .. } =
                    &mut nodes[idx]
                {
                    insert_output_param(child, tail, param, children)?;
                }
            }
            Ok(())
        }
        let mut out_nodes = Vec::new();
        for param in &action_res.outputs {
            let trimmed = param.path.trim_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let segments: Vec<&str> = trimmed.split('/').collect();
            insert_output_param(output_schema, &segments, param, &mut out_nodes)?;
        }
        Ok(Some(Some(nos_data::codec_json::OperationTree {
            schema: Arc::clone(&entry.schema),
            operation: entry.operation.clone(),
            direction: nos_data::codec_json::OperationDirection::Output,
            nodes: out_nodes,
        })))
    }

    async fn read_config_unmasked(
        &self,
        session: Option<u32>,
        datastore: nos_north::tls::Datastore,
        target: &nos_north::tls::NorthboundTarget,
        version: nos_north::tls::ReadVersion,
    ) -> Result<Option<DataTree>, NorthError> {
        if datastore == nos_north::tls::Datastore::Candidate {
            if let Some(sid) = session
                && self.is_private_session(Some(sid))
            {
                return self.read_private_candidate_unmasked(sid, target).await;
            }
            match target {
                nos_north::tls::NorthboundTarget::Device { id, .. } => {
                    let state = self.load_candidate(id).await?;
                    return Ok(Some(state.tree));
                }
                nos_north::tls::NorthboundTarget::Server(_) => {
                    let mut tree = DataTree::new(Arc::clone(&self.schema_server));
                    for device in self.server.list_devices().await? {
                        let existing = self
                            .candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get(&device.id)
                            .map(|state| state.tree.clone());
                        let device_tree = match existing {
                            Some(tree) => tree,
                            None => match self.server.read_config(&device.id, None).await {
                                Ok(Some(tree)) => tree,
                                Ok(None) | Err(_) => continue,
                            },
                        };
                        for (path, node) in device_tree.browse() {
                            if let Some(value) = node.value()
                                && self
                                    .schema_server
                                    .node(&path.to_string())
                                    .is_ok_and(|schema| schema.is_config())
                            {
                                tree.define_text(&path, &value.canonical_form())
                                    .map_err(|e| NorthError::Data(Box::new(e)))?;
                            }
                        }
                    }
                    self.add_server_config(&mut tree, true)?;
                    self.add_service_data(&mut tree, true)?;
                    if devices_projection::asks_for_devices(target) {
                        self.add_devices_container(&mut tree, target, true).await?;
                    }
                    self.add_commit_queue_data(&mut tree).await?;
                    return Ok(Some(tree));
                }
            }
        }
        let nos_north::tls::NorthboundTarget::Device { id, .. } = target else {
            if let nos_north::tls::ReadVersion::Commit(number_value) = version {
                return self
                    .read_server_tree_at_commit(target, number_value)
                    .await
                    .map(Some);
            }
            let mut tree = self.read_server_tree().await?;
            if devices_projection::asks_for_devices(target) {
                self.add_devices_container(&mut tree, target, false).await?;
            }
            return Ok(Some(tree));
        };
        match version {
            nos_north::tls::ReadVersion::Current => self.server.read_config(id, None).await,
            nos_north::tls::ReadVersion::Commit(number_value) => {
                self.server.read_config(id, Some(number_value)).await
            }
            nos_north::tls::ReadVersion::Instant(instant) => {
                let schema = self.server.models(id).await?;
                self.server
                    .store
                    .read_version_a(id, instant, &schema)
                    .map_err(|e| NorthError::Storage(Box::new(e)))
            }
        }
    }

    /// The committed server-level configuration snapshot.
    fn running_server_config_tree(&self) -> Result<DataTree, NorthError> {
        let Some(bytes) = self
            .server
            .store
            .read_annex(SERVER_CONFIG_ANNEX_KEY)
            .map_err(|e| NorthError::Storage(Box::new(e)))?
        else {
            return Ok(DataTree::new(Arc::clone(&self.schema_server)));
        };
        let text = String::from_utf8(bytes).map_err(|e| NorthError::Usage {
            message: format!("invalid stored server configuration: {e}"),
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

    /// Adds the committed or candidate server-level snapshot to a server-tree read.
    fn add_server_config(&self, tree: &mut DataTree, candidate: bool) -> Result<(), NorthError> {
        let pending = if candidate {
            self.server_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .map(|state| state.tree.clone())
        } else {
            None
        };
        let config = match pending {
            Some(config) => config,
            None => self.running_server_config_tree()?,
        };
        merge_tree_contents(tree, &config).map_err(|e| NorthError::Data(Box::new(e)))?;
        Ok(())
    }

    /// Applies a server-level edit to its candidate, retaining the annex version it was based on.
    fn edit_server_candidate(&self, edition: &nos_data::merge::Edition) -> Result<(), NorthError> {
        let mut guard = self
            .server_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut state = match guard.as_ref() {
            Some(state) => state.clone(),
            None => CandidateState {
                base: self
                    .server
                    .store
                    .commit_number_annex(SERVER_CONFIG_ANNEX_KEY)
                    .map_err(|e| NorthError::Storage(Box::new(e)))?,
                tree: self.running_server_config_tree()?,
            },
        };
        let converted = if edition.fingerprint_schema() == state.tree.fingerprint_schema() {
            edition.clone()
        } else {
            nos_data::merge::Edition {
                schema: Arc::clone(state.tree.schema()),
                roots: edition.roots.clone(),
            }
        };
        nos_data::merge::apply_edition(
            &mut state.tree,
            &converted,
            nos_data::merge::DefaultOperation::Merge,
        )
        .map_err(|e| NorthError::Data(Box::new(e)))?;
        *self
            .server
            .server_candidate_data
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(
            nos_data::codec_xml::encoder_xml(
                &state.tree,
                &nos_data::codec_xml::EncodingOptions::default(),
            )
            .into_bytes(),
        );
        *guard = Some(state);
        Ok(())
    }

    /// Validates a server configuration tree (with projected inventory and optional service data)
    /// and returns its serialized XML snapshot.
    pub(super) async fn validate_server_config_tree(
        &self,
        tree: &DataTree,
        service_tree: Option<&DataTree>,
    ) -> Result<Vec<u8>, NorthError> {
        let mut validation_tree = tree.clone();
        if let Some(services) = service_tree {
            merge_tree_contents(&mut validation_tree, services)
                .map_err(|e| NorthError::Data(Box::new(e)))?;
        }
        if self
            .schema_server
            .node("/tailf-ncs:devices/tailf-ncs:device")
            .is_ok()
        {
            let devices = self.server.list_devices().await?;
            let inventory = nos_compat::ncs_models::project_inventory(
                &self.schema_server,
                &devices
                    .into_iter()
                    .map(|device| nos_compat::ncs_models::InventoryLine {
                        name: device.id.as_str().to_owned(),
                        address: device.host,
                        port: device.port,
                        profile: device.profile,
                    })
                    .collect::<Vec<_>>(),
            )
            .map_err(|e| NorthError::Usage {
                message: format!("server inventory could not be projected: {e}"),
            })?;
            for root in inventory.roots() {
                let path = root.path();
                if let Some(sub_tree) = inventory.sub_tree(&path) {
                    validation_tree
                        .graft(&path, sub_tree)
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
            }
        }
        nos_data::validation::validate_complete(
            &validation_tree,
            &nos_data::validation::OptionsValidationComplete::default(),
        )
        .map_err(|report| NorthError::Protocol {
            error_type: nos_north::errors::ErrorType::Application,
            label: nos_north::errors::ErrorLabel::OperationFailed,
            path: report.errors.first().map(|error| error.path.to_string()),
            message: validation_report_message("server configuration validation refused", &report),
            app_tag: None,
            info: Vec::new(),
        })?;
        self.validate_resource_pools_config(tree, service_tree)?;
        Ok(
            nos_data::codec_xml::encoder_xml(
                tree,
                &nos_data::codec_xml::EncodingOptions::default(),
            )
            .into_bytes(),
        )
    }

    /// Checks the server candidate base and returns the serialized snapshot to attach to a commit.
    async fn server_config_candidate_write(&self) -> Result<Option<Vec<u8>>, NorthError> {
        self.server_config_candidate_write_with_services(None).await
    }

    /// Checks the server candidate base and validates it together with optional service data.
    pub(super) async fn server_config_candidate_write_with_services(
        &self,
        service_tree: Option<&DataTree>,
    ) -> Result<Option<Vec<u8>>, NorthError> {
        let state = self
            .server_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(state) = state else {
            let rollback = self.rollback_annex_writes()?;
            return Ok(rollback
                .into_iter()
                .find(|(key, _)| key == SERVER_CONFIG_ANNEX_KEY)
                .map(|(_, bytes)| bytes.unwrap_or_default()));
        };
        let current = self
            .server
            .store
            .commit_number_annex(SERVER_CONFIG_ANNEX_KEY)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        if current != state.base {
            return Err(candidate_expired_error());
        }
        let bytes = self
            .validate_server_config_tree(&state.tree, service_tree)
            .await?;
        Ok(Some(bytes))
    }

    /// A no-device northbound plan used to carry a server-only annex commit through the common API.
    fn server_only_north_plan(&self) -> Result<nos_north::tls::NorthPlan, NorthError> {
        let schema = Arc::clone(&self.schema_server);
        let empty = DataTree::new(Arc::clone(&schema));
        let difference =
            nos_data::diff::diff(&empty, &empty).map_err(|e| NorthError::Data(Box::new(e)))?;
        let id = nos_txn::tracked::IdTransaction::new();
        let fingerprint = PlanFingerprint::from_bytes([0; 32]);
        let plan = Plan {
            id,
            device: DeviceId::new("server-config").map_err(|e| NorthError::Storage(Box::new(e)))?,
            version_base: CommitNumber(0),
            target: nos_data::tree::IdDatastore::Running,
            difference,
            desired: empty,
            revision_sent: nos_data::merge::Edition::new_value(schema.clone()),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint,
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: schema.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        };
        Ok(nos_north::tls::NorthPlan {
            plan,
            fingerprint,
            devices: Vec::new(),
            empty: false,
        })
    }

    async fn read_server_tree(&self) -> Result<DataTree, NorthError> {
        let mut tree = DataTree::new(Arc::clone(&self.schema_server));
        self.add_server_config(&mut tree, false)?;
        for device in self.server.list_devices().await? {
            let schema = match self.server.models(&device.id).await {
                Ok(schema) => schema,
                Err(_) => continue,
            };
            let configuration = match self.server.read_config(&device.id, None).await {
                Ok(Some(configuration)) => configuration,
                Ok(None) => continue,
                Err(error) => return Err(error),
            };
            for (path, node) in configuration.browse() {
                let Some(value) = node.value() else {
                    continue;
                };
                if self
                    .schema_server
                    .node(&path.to_string())
                    .is_ok_and(|n| n.is_config())
                    && schema.node(&path.to_string()).is_ok_and(|n| n.is_config())
                {
                    tree.define_text(&path, &value.canonical_form())
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
            }
        }
        self.add_service_data(&mut tree, false)?;
        self.add_commit_queue_data(&mut tree).await?;
        Ok(tree)
    }

    async fn add_commit_queue_data(&self, tree: &mut DataTree) -> Result<(), NorthError> {
        use nos_data::path::{DataPath, Predicate, Step};
        use nos_txn::commit_queue::{ItemState, QueueFilter};

        let queue = nos_txn::commit_queue::CommitQueue::open(
            Arc::clone(&self.server.store),
            self.queue_settings
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            Arc::new(LowerAlarms),
        )
        .map_err(lsa_queue_error)?;
        let base = DataPath::parse("/tailf-ncs:devices/tailf-ncs:commit-queue")
            .map_err(|error| NorthError::Data(Box::new(error)))?;
        let define = |tree: &mut DataTree, path: DataPath, value: &str| {
            tree.define_text(&path, value)
                .map_err(|error| NorthError::Data(Box::new(error)))
        };
        let mut write_item =
            |id: u64, status: &str, devices: Vec<DeviceId>, services: Vec<String>| {
                let item = base.join(Step::new_value(
                    Some("tailf-ncs"),
                    "queue-item",
                    Predicate::Keys(vec![("id".to_owned(), id.to_string())]),
                ));
                define(
                    tree,
                    item.join(Step::simple(Some("tailf-ncs"), "status")),
                    status,
                )?;
                for device in devices {
                    define(
                        tree,
                        item.join(Step::new_value(
                            Some("tailf-ncs"),
                            "device",
                            Predicate::DataValue(device.to_string()),
                        )),
                        &device.to_string(),
                    )?;
                }
                for service in services {
                    define(
                        tree,
                        item.join(Step::new_value(
                            Some("tailf-ncs"),
                            "service",
                            Predicate::DataValue(service.clone()),
                        )),
                        &service,
                    )?;
                }
                Ok::<(), NorthError>(())
            };
        for item in queue
            .list_entries(QueueFilter::default())
            .map_err(lsa_queue_error)?
        {
            let status = match item.state {
                ItemState::Waiting { .. } | ItemState::Locked { .. } => "waiting",
                ItemState::InProgress => "executing",
            };
            write_item(item.id.0, status, item.devices, item.services)?;
        }
        for item in queue.terminated_ones(1_000).map_err(lsa_queue_error)? {
            let status = if item.failed_items.is_empty() {
                "completed"
            } else {
                "failed"
            };
            let devices = item
                .succeeded_all
                .into_iter()
                .chain(item.failed_items.into_iter().map(|(device, _)| device))
                .collect();
            write_item(item.id.0, status, devices, item.services)?;
        }
        if let Some(top) = self.server.lsa_top() {
            for item in top
                .queue()
                .list(nos_txn::lsa_queue::LsaFilter::default())
                .map_err(|error| {
                    lsa_denial(
                        nos_north::errors::ErrorLabel::OperationFailed,
                        &describe_failure(&error),
                    )
                })?
            {
                use nos_txn::lsa_queue::LsaState;
                let status = match item.state {
                    LsaState::Waiting { .. } | LsaState::Locked { .. } => "waiting",
                    LsaState::Submitting | LsaState::WaitingLower { .. } => "executing",
                    LsaState::Completed => "completed",
                    LsaState::Failed { .. } => "failed",
                };
                write_item(
                    item.id.0,
                    status,
                    item.lower_nodes
                        .keys()
                        .map(|node| {
                            DeviceId::new(node.as_str())
                                .map_err(|error| NorthError::Storage(Box::new(error)))
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    item.services,
                )?;
            }
            for item in top.queue().completed(1_000).map_err(|error| {
                lsa_denial(
                    nos_north::errors::ErrorLabel::OperationFailed,
                    &describe_failure(&error),
                )
            })? {
                let devices = item
                    .succeeded
                    .keys()
                    .chain(item.failed.keys())
                    .map(|node| {
                        DeviceId::new(node.as_str())
                            .map_err(|error| NorthError::Storage(Box::new(error)))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                write_item(
                    item.id.0,
                    if item.failed.is_empty() {
                        "completed"
                    } else {
                        "failed"
                    },
                    devices,
                    item.services,
                )?;
            }
        }
        Ok(())
    }

    async fn load_candidate(&self, id: &DeviceId) -> Result<CandidateState, NorthError> {
        if let Some(state) = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
        {
            return Ok(state);
        }
        let schema = self.server.models(id).await?;
        let config = self
            .server
            .store
            .read_config(id, &schema)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        let state = CandidateState {
            base: config.as_ref().map(|c| c.version),
            tree: config
                .map(|c| c.tree)
                .unwrap_or_else(|| DataTree::new(schema)),
        };
        Ok(state)
    }

    fn verify_candidate_lock(&self, identity: &nos_north::tls::Identity) -> Result<(), NorthError> {
        if let Some(holder) = self
            .northbound_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&nos_north::tls::Datastore::Candidate)
            .filter(|holder| Some(holder.session) != identity.session)
            .cloned()
        {
            return Err(NorthError::Protocol {
                error_type: nos_north::errors::ErrorType::Protocol,
                label: nos_north::errors::ErrorLabel::LockDenied,
                path: None,
                message: "the candidate datastore is locked by another session".to_owned(),
                app_tag: None,
                info: vec![("session-id".to_owned(), holder.session.to_string())],
            });
        }
        Ok(())
    }

    fn invalidate_candidate_plans(&self) {
        let mut plans = self
            .plans_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ids = plans.keys().copied().collect::<Vec<_>>();
        plans.clear();
        let mut expired = ids;
        let mut server_plans = self
            .server_config_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        expired.extend(server_plans.keys().copied());
        server_plans.clear();
        let mut ned_plans = self
            .inventory_ned_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let expired_ned: Vec<_> = ned_plans
            .iter()
            .filter(|(_, plan)| plan.from_candidate)
            .map(|(id, _)| *id)
            .collect();
        for id in &expired_ned {
            ned_plans.remove(id);
        }
        expired.extend(expired_ned);
        let mut onb_plans = self
            .onboarding_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let expired_onb: Vec<_> = onb_plans
            .iter()
            .filter(|(_, plan)| plan.from_candidate)
            .map(|(id, _)| *id)
            .collect();
        for id in &expired_onb {
            onb_plans.remove(id);
        }
        expired.extend(expired_onb);
        self.candidate_plan_texts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.plans_candidate_expired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(expired);
    }
}

fn unconnected_operation_error(name: &'static str) -> NorthError {
    NorthError::Protocol {
        error_type: nos_north::errors::ErrorType::Application,
        label: nos_north::errors::ErrorLabel::OperationNotSupported,
        path: None,
        message: format!("operation {name} has no assembled equivalent in J1-J3"),
        app_tag: None,
        info: Vec::new(),
    }
}

fn mixed_service_edit_error() -> NorthError {
    NorthError::Protocol {
        error_type: nos_north::errors::ErrorType::Application,
        label: nos_north::errors::ErrorLabel::OperationFailed,
        path: None,
        message: "one change cannot mix service data and device data : validate them separately"
            .to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn candidate_expired_error() -> NorthError {
    NorthError::Protocol {
        error_type: nos_north::errors::ErrorType::Application,
        label: nos_north::errors::ErrorLabel::OperationFailed,
        path: None,
        message: "candidate is based on a stale running".to_owned(),
        app_tag: Some("candidate-perime".to_owned()),
        info: Vec::new(),
    }
}

fn action_result_sync(
    entry: &nos_data::codec_json::OperationTree,
    device: &DeviceId,
    outcome: bool,
) -> Result<Option<nos_data::codec_json::OperationTree>, NorthError> {
    use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
    use nos_data::path::{DataPath, Predicate, Step};
    use nos_yang::schema::NodeKind;

    let schema_path = DataPath::from_steps(
        entry
            .operation
            .steps()
            .iter()
            .map(|step| Step::new_value(step.module.as_deref(), &step.name, Predicate::NoneValue))
            .collect(),
    );
    let Ok(action) = entry.schema.node(&schema_path.to_string()) else {
        return Ok(None);
    };
    let Some(output) = action
        .children()
        .into_iter()
        .find(|node| node.kind() == NodeKind::Output)
    else {
        return Ok(None);
    };
    let Some(sync_resultat) = output
        .children()
        .into_iter()
        .find(|node| node.name() == "sync-result" && node.kind() == NodeKind::List)
    else {
        return Ok(None);
    };
    let Some(device_schema) = sync_resultat
        .children()
        .into_iter()
        .find(|node| node.name() == "device" && node.kind() == NodeKind::Leaf)
    else {
        return Ok(None);
    };
    let Some(feuille_resultat) = sync_resultat
        .children()
        .into_iter()
        .find(|node| node.name() == "result" && node.kind() == NodeKind::Leaf)
    else {
        return Ok(None);
    };
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes: vec![NodeOperation::List {
            node: sync_resultat.id(),
            keys: vec![(
                device_schema.id(),
                nos_data::value::DataValue::Chain(device.as_str().to_owned()),
            )],
            children: vec![NodeOperation::Leaf {
                node: feuille_resultat.id(),
                value: nos_data::value::DataValue::Boolean(outcome),
            }],
        }],
    }))
}

fn action_result_compares(
    entry: &nos_data::codec_json::OperationTree,
    text: String,
) -> Option<nos_data::codec_json::OperationTree> {
    use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
    use nos_yang::schema::NodeKind;

    let schema_path = nos_data::path::DataPath::from_steps(
        entry
            .operation
            .steps()
            .iter()
            .map(|step| {
                nos_data::path::Step::new_value(
                    step.module.as_deref(),
                    &step.name,
                    nos_data::path::Predicate::NoneValue,
                )
            })
            .collect(),
    );
    let action = entry.schema.node(&schema_path.to_string()).ok()?;
    let output = action
        .children()
        .into_iter()
        .find(|node| node.kind() == NodeKind::Output)?;
    let leaf = output.children().into_iter().find(|node| {
        node.kind() == NodeKind::Leaf
            && ["result", "diff", "difference", "text"]
                .iter()
                .any(|name| node.name().contains(name))
    })?;
    Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes: vec![NodeOperation::Leaf {
            node: leaf.id(),
            value: nos_data::value::DataValue::Chain(text),
        }],
    })
}

fn operation_values(
    entry: &nos_data::codec_json::OperationTree,
    name: &str,
) -> Vec<nos_data::value::DataValue> {
    use nos_data::codec_json::NodeOperation;

    fn walk(
        entry: &nos_data::codec_json::OperationTree,
        nodes: &[NodeOperation],
        name: &str,
        values: &mut Vec<nos_data::value::DataValue>,
    ) {
        for operation in nodes {
            match operation {
                NodeOperation::Leaf { node, value } | NodeOperation::ListLeaf { node, value } => {
                    if entry
                        .schema
                        .node_by_id(*node)
                        .is_some_and(|schema| schema.name() == name)
                    {
                        values.push(value.clone());
                    }
                }
                NodeOperation::Container { children, .. }
                | NodeOperation::List { children, .. } => {
                    walk(entry, children, name, values);
                }
            }
        }
    }

    let mut values = Vec::new();
    walk(entry, &entry.nodes, name, &mut values);
    values
}

fn migration_paths_overlap(
    left: &nos_data::path::DataPath,
    right: &nos_data::path::DataPath,
) -> bool {
    let left_steps = left.steps();
    let right_steps = right.steps();
    left_steps.starts_with(right_steps) || right_steps.starts_with(left_steps)
}

fn action_result_migrate(
    entry: &nos_data::codec_json::OperationTree,
    report: &nos_devices::migration::MigrationReport,
) -> Result<Option<nos_data::codec_json::OperationTree>, NorthError> {
    use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
    use nos_data::value::DataValue;
    use nos_yang::schema::NodeKind;

    let path = nos_data::path::DataPath::from_steps(
        entry
            .operation
            .steps()
            .iter()
            .map(|step| {
                nos_data::path::Step::new_value(
                    step.module.as_deref(),
                    &step.name,
                    nos_data::path::Predicate::NoneValue,
                )
            })
            .collect(),
    );
    let action = entry
        .schema
        .node(&path.to_string())
        .map_err(|_| unconnected_operation_error("migrate action output schema is unavailable"))?;
    let output = action
        .children()
        .into_iter()
        .find(|node| node.kind() == NodeKind::Output)
        .ok_or_else(|| unconnected_operation_error("migrate action has no output schema"))?;
    let child = |name: &str, kind: NodeKind| {
        output
            .children()
            .into_iter()
            .find(|node| node.name() == name && node.kind() == kind)
    };
    let mut nodes = Vec::new();
    if let Some(results) = child("migrate-result", NodeKind::List) {
        let fields = results.children();
        let device = fields.iter().find(|node| node.name() == "device");
        let succeeded = fields.iter().find(|node| node.name() == "result");
        let info = fields.iter().find(|node| node.name() == "info");
        if let (Some(device), Some(succeeded)) = (device, succeeded) {
            for result in &report.migrate_result {
                let mut children = vec![NodeOperation::Leaf {
                    node: succeeded.id(),
                    value: DataValue::Boolean(result.result),
                }];
                if let Some(info) = info {
                    children.push(NodeOperation::Leaf {
                        node: info.id(),
                        value: DataValue::Chain(result.info.clone()),
                    });
                }
                nodes.push(NodeOperation::List {
                    node: results.id(),
                    keys: vec![(device.id(), DataValue::Chain(result.device.clone()))],
                    children,
                });
            }
        }
    }
    if let Some(list) = child("modified-path", NodeKind::List) {
        let fields = list.children();
        let path_node = fields.iter().find(|node| node.name() == "path");
        let info_node = fields.iter().find(|node| node.name() == "info");
        let compatible_node = fields
            .iter()
            .find(|node| node.name() == "backward-compatible");
        let affected_list = fields.iter().find(|node| node.name() == "affected-service");
        let affected_id = affected_list
            .and_then(|list| list.children().into_iter().find(|node| node.name() == "id"));
        if let (Some(path_node), Some(info_node), Some(compatible_node)) =
            (path_node, info_node, compatible_node)
        {
            for modified in &report.modified_paths {
                let mut children = vec![
                    NodeOperation::Leaf {
                        node: info_node.id(),
                        value: DataValue::Chain(modified.info.clone()),
                    },
                    NodeOperation::Leaf {
                        node: compatible_node.id(),
                        value: DataValue::Boolean(modified.backward_compatible),
                    },
                ];
                if let (Some(affected_list), Some(affected_id)) = (affected_list, affected_id) {
                    for service in &report.affected_services {
                        children.push(NodeOperation::List {
                            node: affected_list.id(),
                            keys: vec![(affected_id.id(), DataValue::Chain(service.clone()))],
                            children: Vec::new(),
                        });
                    }
                }
                nodes.push(NodeOperation::List {
                    node: list.id(),
                    keys: vec![(path_node.id(), DataValue::Chain(modified.path.to_string()))],
                    children,
                });
            }
        }
    }
    if let Some(services) = child("affected-services", NodeKind::LeavesList) {
        nodes.extend(
            report
                .affected_services
                .iter()
                .map(|service| NodeOperation::ListLeaf {
                    node: services.id(),
                    value: DataValue::Chain(service.clone()),
                }),
        );
    }
    if let Some(services) = child("affected-services-with-changes", NodeKind::LeavesList) {
        nodes.extend(
            report
                .affected_services
                .iter()
                .map(|service| NodeOperation::ListLeaf {
                    node: services.id(),
                    value: DataValue::Chain(service.clone()),
                }),
        );
    }
    if let Some(info) = child("info", NodeKind::Leaf)
        && let Some(value) = &report.info
    {
        nodes.push(NodeOperation::Leaf {
            node: info.id(),
            value: DataValue::Chain(value.clone()),
        });
    }
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes,
    }))
}

impl ServerCore {
    async fn commit_queue_operation_internal(
        &self,
        operation: nos_north::tls::CommitQueueOperation,
    ) -> Result<String, NorthError> {
        use nos_north::tls::CommitQueueOperation;
        use nos_txn::commit_queue::{ItemState, QueueFilter, WaitResult};
        use std::fmt::Write as _;

        if let Some(top) = self.server.lsa_top() {
            use nos_txn::lsa_queue::{LsaFilter, LsaState, LsaWaitResult};
            let queue = top.queue();
            let result = match operation {
                CommitQueueOperation::List => {
                    let active = queue.list(LsaFilter::default()).map_err(|error| {
                        lsa_denial(
                            nos_north::errors::ErrorLabel::OperationFailed,
                            &describe_failure(&error),
                        )
                    })?;
                    let completed = queue.completed(1_000).map_err(|error| {
                        lsa_denial(
                            nos_north::errors::ErrorLabel::OperationFailed,
                            &describe_failure(&error),
                        )
                    })?;
                    if active.is_empty() && completed.is_empty() {
                        "the queue is empty\n".to_owned()
                    } else {
                        let mut text = String::from("id\tstate\tdevices\tservices\n");
                        for item in active {
                            let state = match item.state {
                                LsaState::Waiting { .. } | LsaState::Locked { .. } => "waiting",
                                LsaState::Submitting | LsaState::WaitingLower { .. } => "executing",
                                LsaState::Completed => "completed",
                                LsaState::Failed { .. } => "failed",
                            };
                            let devices = item
                                .lower_nodes
                                .keys()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",");
                            let services = if item.services.is_empty() {
                                "-".to_owned()
                            } else {
                                item.services.join(",")
                            };
                            let _ = writeln!(text, "{}\t{state}\t{devices}\t{services}", item.id.0);
                        }
                        for item in completed {
                            let devices = item
                                .succeeded
                                .keys()
                                .chain(item.failed.keys())
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",");
                            let state = if item.failed.is_empty() {
                                "completed"
                            } else {
                                "failed"
                            };
                            let services = if item.services.is_empty() {
                                "-".to_owned()
                            } else {
                                item.services.join(",")
                            };
                            let _ = writeln!(text, "{}\t{state}\t{devices}\t{services}", item.id.0);
                        }
                        text
                    }
                }
                CommitQueueOperation::Lock(id) => {
                    queue
                        .lock(nos_txn::commit_queue::IdElement(id))
                        .map_err(|error| {
                            lsa_denial(
                                nos_north::errors::ErrorLabel::OperationFailed,
                                &describe_failure(&error),
                            )
                        })?;
                    format!("item {id} locked\n")
                }
                CommitQueueOperation::Unlock(id) => {
                    queue
                        .unlock(nos_txn::commit_queue::IdElement(id))
                        .map_err(|error| {
                            lsa_denial(
                                nos_north::errors::ErrorLabel::OperationFailed,
                                &describe_failure(&error),
                            )
                        })?;
                    format!("item {id} unlocked\n")
                }
                CommitQueueOperation::Delete(id) => {
                    queue
                        .delete(nos_txn::commit_queue::IdElement(id))
                        .map_err(|error| {
                            lsa_denial(
                                nos_north::errors::ErrorLabel::OperationFailed,
                                &describe_failure(&error),
                            )
                        })?;
                    format!("item {id} deleted\n")
                }
                CommitQueueOperation::Wait { id, timeout } => {
                    match queue
                        .wait(nos_txn::commit_queue::IdElement(id), Some(timeout))
                        .await
                        .map_err(|error| {
                            lsa_denial(
                                nos_north::errors::ErrorLabel::OperationFailed,
                                &describe_failure(&error),
                            )
                        })? {
                        LsaWaitResult::Completed(_) => format!("item {id} completed\n"),
                        LsaWaitResult::TimedOut => format!("timeout waiting for item {id}\n"),
                    }
                }
                CommitQueueOperation::WaitEmpty { timeout } => {
                    match queue.wait_empty(Some(timeout)).await.map_err(|error| {
                        lsa_denial(
                            nos_north::errors::ErrorLabel::OperationFailed,
                            &describe_failure(&error),
                        )
                    })? {
                        LsaWaitResult::Completed(_) => "the queue is empty\n".to_owned(),
                        LsaWaitResult::TimedOut => {
                            "timeout waiting for an empty queue\n".to_owned()
                        }
                    }
                }
                CommitQueueOperation::Prune { id, devices } => {
                    let nodes = devices
                        .into_iter()
                        .filter_map(|device| top.lower_node_of(&device).map(|entry| entry.id))
                        .collect::<Vec<_>>();
                    let count = queue
                        .prune(nos_txn::commit_queue::IdElement(id), &nodes)
                        .map_err(|error| {
                            lsa_denial(
                                nos_north::errors::ErrorLabel::OperationFailed,
                                &describe_failure(&error),
                            )
                        })?;
                    format!("{count} device change(s) pruned from item {id}\n")
                }
                CommitQueueOperation::Purge(devices) => {
                    let nodes = devices
                        .into_iter()
                        .filter_map(|device| top.lower_node_of(&device).map(|entry| entry.id))
                        .collect::<Vec<_>>();
                    let count = queue.purge(&nodes).map_err(|error| {
                        lsa_denial(
                            nos_north::errors::ErrorLabel::OperationFailed,
                            &describe_failure(&error),
                        )
                    })?;
                    format!("{count} item(s) purged\n")
                }
                CommitQueueOperation::Clear => {
                    let count = queue.clear().map_err(|error| {
                        lsa_denial(
                            nos_north::errors::ErrorLabel::OperationFailed,
                            &describe_failure(&error),
                        )
                    })?;
                    format!("{count} item(s) cleared\n")
                }
            };
            return Ok(result);
        }

        let lower = self.lower_queue().await?;
        let queue = &lower.queue;
        let response = match operation {
            CommitQueueOperation::List => {
                let active = queue
                    .list_entries(QueueFilter::default())
                    .map_err(lsa_queue_error)?;
                let completed = queue.terminated_ones(1_000).map_err(lsa_queue_error)?;
                if active.is_empty() && completed.is_empty() {
                    "the queue is empty\n".to_owned()
                } else {
                    let mut text = String::from("id\tstate\tdevices\tservices\n");
                    for item in active {
                        let state = match item.state {
                            ItemState::Waiting { .. } => "waiting",
                            ItemState::InProgress => "executing",
                            ItemState::Locked { .. } => "waiting",
                        };
                        let devices = item
                            .devices
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        let services = item.services.join(",");
                        let services = if services.is_empty() { "-" } else { &services };
                        let _ = writeln!(text, "{}\t{state}\t{devices}\t{services}", item.id.0);
                    }
                    for item in completed {
                        let state = if item.failed_items.is_empty() {
                            "completed"
                        } else {
                            "failed"
                        };
                        let devices = item
                            .succeeded_all
                            .iter()
                            .chain(item.failed_items.iter().map(|(device, _)| device))
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        let services = if item.services.is_empty() {
                            "-".to_owned()
                        } else {
                            item.services.join(",")
                        };
                        let _ = writeln!(text, "{}\t{state}\t{devices}\t{services}", item.id.0);
                    }
                    text
                }
            }
            CommitQueueOperation::Lock(id) => {
                queue
                    .acquire_lock(nos_txn::commit_queue::IdElement(id))
                    .map_err(lsa_queue_error)?;
                format!("item {id} locked\n")
            }
            CommitQueueOperation::Unlock(id) => {
                queue
                    .unlock(nos_txn::commit_queue::IdElement(id))
                    .map_err(lsa_queue_error)?;
                format!("item {id} unlocked\n")
            }
            CommitQueueOperation::Delete(id) => {
                queue
                    .delete(nos_txn::commit_queue::IdElement(id))
                    .map_err(lsa_queue_error)?;
                format!("item {id} deleted\n")
            }
            CommitQueueOperation::Prune { id, devices } => {
                let count = queue
                    .prune(nos_txn::commit_queue::IdElement(id), &devices)
                    .map_err(lsa_queue_error)?;
                format!("{count} device change(s) pruned from item {id}\n")
            }
            CommitQueueOperation::Purge(devices) => {
                let count = queue.purge(&devices).map_err(lsa_queue_error)?;
                format!("{count} item(s) purged\n")
            }
            CommitQueueOperation::Clear => {
                let count = queue.clear().map_err(lsa_queue_error)?;
                format!("{count} item(s) cleared\n")
            }
            CommitQueueOperation::Wait { id, timeout } => {
                match queue
                    .wait(nos_txn::commit_queue::IdElement(id), Some(timeout))
                    .await
                    .map_err(lsa_queue_error)?
                {
                    WaitResult::Finished(_) => format!("item {id} completed\n"),
                    WaitResult::Timeout => format!("timeout waiting for item {id}\n"),
                }
            }
            CommitQueueOperation::WaitEmpty { timeout } => {
                match queue
                    .wait_empty(Some(timeout))
                    .await
                    .map_err(lsa_queue_error)?
                {
                    WaitResult::Finished(_) => "the queue is empty\n".to_owned(),
                    WaitResult::Timeout => "timeout waiting for an empty queue\n".to_owned(),
                }
            }
        };
        Ok(response)
    }
}

impl nos_north::tls::Core for ServerCore {
    fn commit_queue_operation(
        &self,
        identity: &nos_north::tls::Identity,
        operation: nos_north::tls::CommitQueueOperation,
    ) -> nos_north::tls::FutureCore<'_, String> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.commit_queue_operation_internal(operation).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn packages_state(
        &self,
    ) -> nos_north::tls::FutureCore<'_, Vec<nos_north::commands::PackageSummary>> {
        Box::pin(async move {
            let loader = self
                .server
                .loader_j6
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .ok_or_else(|| NorthError::Packages {
                    reason: "server not started".to_owned(),
                })?;
            let service_schemas = self
                .server
                .schemas_services
                .by_package
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            Ok(loader
                .state()
                .into_iter()
                .map(|package| {
                    let mut components = package
                        .components
                        .into_iter()
                        .map(|component| nos_north::commands::ComponentSummary {
                            name: component.name,
                            kind: component.kind.label().to_owned(),
                            class_name: component.class_name,
                            status: component.status.text().to_owned(),
                        })
                        .collect::<Vec<_>>();
                    if let Some(schema) = service_schemas.get(&package.name) {
                        components.extend(schema.service_points().into_iter().map(|(point, _)| {
                            nos_north::commands::ComponentSummary {
                                name: point.clone(),
                                kind: if self.server.is_nano_servicepoint(&point) {
                                    "nano"
                                } else {
                                    "service"
                                }
                                .to_owned(),
                                class_name: None,
                                status: "active".to_owned(),
                            }
                        }));
                    }
                    nos_north::commands::PackageSummary {
                        name: package.name,
                        version: package.version,
                        active: package.status == nos_compat::loader::PackageStatus::Active,
                        error: package.error.map(|error| error.to_string()),
                        warnings: package.warnings,
                        components,
                    }
                })
                .collect())
        })
    }

    fn package_detail(&self, name: &str) -> nos_north::tls::FutureCore<'_, Option<String>> {
        let name = name.to_owned();
        Box::pin(async move {
            let loader = self
                .server
                .loader_j6
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let Some(set) = loader.and_then(|loader| loader.set()) else {
                return Ok(None);
            };
            let Some(package) = set
                .packages
                .iter()
                .find(|package| package.state.name == name)
            else {
                return Ok(None);
            };
            let mut lines = vec![
                format!("Package: {}", package.state.name),
                format!("Version: {}", package.state.version),
                format!(
                    "Oper-status: {}",
                    if package.state.status == nos_compat::loader::PackageStatus::Active {
                        "up"
                    } else {
                        "error"
                    }
                ),
            ];
            for component in &package.state.components {
                let ned_id = match &component.kind {
                    nos_compat::meta_package::ComponentKind::Ned(ned) => {
                        ned.ned_id.as_ref().map(ToString::to_string)
                    }
                    _ => None,
                };
                let component_type = match &component.kind {
                    nos_compat::meta_package::ComponentKind::Ned(_) => "ned",
                    nos_compat::meta_package::ComponentKind::Application(application)
                        if application.language
                            == nos_compat::meta_package::ApplicationLanguage::Python =>
                    {
                        "python"
                    }
                    _ => component.kind.label(),
                };
                let suffix = component
                    .class_name
                    .as_ref()
                    .map(|class| format!(" class {class}"))
                    .unwrap_or_default();
                let ned = ned_id.map(|id| format!(" ned-id {id}")).unwrap_or_default();
                lines.push(format!(
                    "Component: {} ({}){}{}",
                    component.name, component_type, suffix, ned
                ));
                if let Some(error) = &component.error {
                    lines.push(format!("  Error: {error}"));
                }
            }
            if let Some(schema) = self
                .server
                .schemas_services
                .by_package
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&name)
                .cloned()
            {
                for (point, _) in schema.service_points() {
                    lines.push(format!(
                        "Component: {point} ({})",
                        if self.server.is_nano_servicepoint(&point) {
                            "nano"
                        } else {
                            "service"
                        }
                    ));
                }
            }
            if let Some(meta) = &package.meta {
                let supported = meta
                    .ned_id_supported
                    .iter()
                    .map(ToString::to_string)
                    .chain(
                        meta.ned_id_expressions
                            .iter()
                            .map(|expression| format!("/{expression}/")),
                    )
                    .collect::<Vec<_>>();
                lines.push(format!(
                    "Supported NED IDs: {}",
                    if supported.is_empty() {
                        "-".to_owned()
                    } else {
                        supported.join(", ")
                    }
                ));
                lines.push(format!(
                    "Template loading mode: {}",
                    match meta.mode_templates {
                        nos_compat::meta_package::TemplateLoadingMode::Strict => "strict",
                        nos_compat::meta_package::TemplateLoadingMode::Releases => "relaxed",
                    }
                ));
            }
            if let Some(content) = &package.package {
                for template in content.templates() {
                    lines.push(format!("Template: {}", template.name()));
                }
            }
            let vm_state = package.state.vm.as_deref().and_then(|name| {
                self.server
                    .bridge_j6
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .and_then(|bridge| {
                        bridge
                            .vms_state()
                            .into_iter()
                            .find(|vm| vm.id.name() == name)
                    })
                    .map(|vm| {
                        (
                            vm.status.text().to_owned(),
                            vm.last_error
                                .map(|error| format!("{} ({})", error.class_name, error.message)),
                        )
                    })
            });
            lines.push(format!(
                "Python VM: {}",
                match (package.state.vm.as_deref(), vm_state.as_ref()) {
                    (Some(name), Some((status, _))) => format!("{name} ({status})"),
                    (Some(name), None) => format!("{name} (not running)"),
                    (None, _) => "-".to_owned(),
                }
            ));
            if let Some((_, Some(error))) = vm_state {
                lines.push(format!("Python VM error: {error}"));
            }
            if let Some(error) = &package.state.error {
                lines.push(format!("Error: {error}"));
            }
            Ok(Some(lines.join("\n")))
        })
    }

    fn package_module_capabilities(&self) -> Vec<String> {
        self.package_modules
            .iter()
            .filter_map(|name| self.schema_server.module_ref(name))
            .map(|module| {
                let mut uri = format!("{}?module={}", module.namespace, module.name);
                if let Some(revision) = &module.revision {
                    uri.push_str("&revision=");
                    uri.push_str(revision);
                }
                uri
            })
            .collect()
    }

    fn schema_server(&self) -> Arc<YangContext> {
        Arc::clone(&self.schema_server)
    }

    fn schema_device(&self, id: &DeviceId) -> nos_north::tls::FutureCore<'_, Arc<YangContext>> {
        let id = id.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.server.models(&id).await;
            crate::observability::observe_request_j4(
                "other",
                outcome.is_ok(),
                None,
                start.elapsed(),
            );
            outcome
        })
    }

    fn list_ned_ids(&self) -> nos_north::tls::FutureCore<'_, Vec<String>> {
        Box::pin(async move { Ok(self.server.list_known_ned_ids(Some(&self.schema_server))) })
    }

    fn list_devices(&self) -> nos_north::tls::FutureCore<'_, Vec<DeviceId>> {
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self
                .server
                .list_devices()
                .await
                .map(|list| list.into_iter().map(|device| device.id).collect());
            crate::observability::observe_request_j4(
                "other",
                outcome.is_ok(),
                None,
                start.elapsed(),
            );
            outcome
        })
    }

    fn list_inventory(
        &self,
        _identity: &nos_north::tls::Identity,
    ) -> nos_north::tls::FutureCore<'_, Vec<nos_north::tls::DeviceSummary>> {
        Box::pin(async move {
            let mut rows: Vec<nos_north::tls::DeviceSummary> = self
                .server
                .list_devices()
                .await?
                .into_iter()
                .map(|device| nos_north::tls::DeviceSummary {
                    sync: Some(self.server.sync_status_text(&device.id)),
                    id: device.id,
                    address: Some(device.host),
                    port: Some(device.port),
                    profile: Some(device.profile),
                })
                .collect();
            rows.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
            Ok(rows)
        })
    }

    fn device_details(
        &self,
        identity: &nos_north::tls::Identity,
        id: &DeviceId,
    ) -> nos_north::tls::FutureCore<'_, String> {
        let id = id.clone();
        let identity = identity.clone();
        Box::pin(async move {
            let row = self
                .list_inventory(&identity)
                .await?
                .into_iter()
                .find(|row| row.id == id)
                .ok_or_else(|| NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Application,
                    label: nos_north::errors::ErrorLabel::DataMissing,
                    path: None,
                    message: format!("unknown device {id}"),
                    app_tag: None,
                    info: Vec::new(),
                })?;
            let ned_id = Inventory::on(&self.server.store)
                .ned_id(&id)
                .map_err(|error| NorthError::Device(Box::new(error)))?;
            let warning = self.server.ned_warning_text(&id);
            let mut lines = vec![format!("device {id}")];
            if let Some(address) = row.address {
                lines.push(format!("  address: {address}"));
            }
            if let Some(port) = row.port {
                lines.push(format!("  port: {port}"));
            }
            if let Some(profile) = row.profile {
                lines.push(format!("  profile: {profile}"));
            }
            if let Some(ned_id) = ned_id {
                lines.push(format!("  ned-id: {ned_id}"));
            }
            if let Some(warning) = warning {
                lines.push(format!("  connection warning: {warning}"));
            }
            if let Some(sync) = row.sync {
                lines.push(format!("  sync: {sync}"));
            }
            Ok(format!("{}\n", lines.join("\n")))
        })
    }

    fn read_config(
        &self,
        identity: &nos_north::tls::Identity,
        datastore: nos_north::tls::Datastore,
        target: &nos_north::tls::NorthboundTarget,
        version: nos_north::tls::ReadVersion,
    ) -> nos_north::tls::FutureCore<'_, Option<DataTree>> {
        let start = std::time::Instant::now();
        let author = identity.clone();
        let target = target.clone();
        Box::pin(async move {
            let outcome = self
                .read_config_unmasked(author.session, datastore, &target, version)
                .await
                .map(|tree| tree.map(|tree| self.guard_read(&author, &target, tree)));
            observe_listener_call(&author, &outcome, start, None);
            outcome
        })
    }

    fn read_config_for_write(
        &self,
        identity: &nos_north::tls::Identity,
        datastore: nos_north::tls::Datastore,
        target: &nos_north::tls::NorthboundTarget,
        version: nos_north::tls::ReadVersion,
    ) -> nos_north::tls::FutureCore<'_, Option<DataTree>> {
        let session = identity.session;
        let target = target.clone();
        Box::pin(async move {
            self.read_config_unmasked(session, datastore, &target, version)
                .await
        })
    }

    fn read_state(
        &self,
        identity: &nos_north::tls::Identity,
        target: &nos_north::tls::NorthboundTarget,
    ) -> nos_north::tls::FutureCore<'_, Option<DataTree>> {
        let identity = identity.clone();
        let target = target.clone();
        let state_target = target.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = match target {
                nos_north::tls::NorthboundTarget::Server(_) => {
                    async {
                        let transactions = self.server.transaction_states().await?;
                        let waiting = transactions
                            .iter()
                            .filter(|t| {
                                matches!(t.state, nos_txn::confirmed::ConfirmationState::Waiting)
                            })
                            .count();
                        let mut tree = DataTree::new(Arc::clone(&self.schema_server));
                        for (path, value) in [
                            ("/nos-server:system-state/status", "running".to_owned()),
                            (
                                "/nos-server:system-state/pending-confirmed-commits",
                                waiting.to_string(),
                            ),
                        ] {
                            let path = nos_data::path::DataPath::parse(path)
                                .map_err(|e| NorthError::Data(Box::new(e)))?;
                            tree.define_text(&path, &value)
                                .map_err(|e| NorthError::Data(Box::new(e)))?;
                        }
                        let operational =
                            self.server.operational_state_tree(&self.schema_server)?;
                        merge_tree_contents(&mut tree, &operational)
                            .map_err(|error| NorthError::Data(Box::new(error)))?;
                        if let Some(node) = self.cluster_node() {
                            crate::cluster_admin::project_cluster_state_tree(
                                &self.schema_server,
                                &mut tree,
                                &node.status(),
                            )?;
                        }
                        Ok(Some(tree))
                    }
                    .await
                }
                // J1-J3 does not expose an operational read of devices via `Server`.
                nos_north::tls::NorthboundTarget::Device { .. } => Ok(None),
            };
            let outcome = outcome.map(|tree: Option<DataTree>| {
                tree.map(|tree| self.guard_read(&identity, &state_target, tree))
            });
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn prepare_plan(
        &self,
        identity: &nos_north::tls::Identity,
        modifications: Vec<nos_north::tls::NorthboundModification>,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::NorthPlan> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = async {
                self.keep_cluster_write()?;
                self.verify_not_exclusively_locked(&identity)?;
                if modifications.is_empty() {
                    return Err(NorthError::Usage {
                        message: "missing modification".to_owned(),
                    });
                }
                self.authorize_modifications(
                    &identity,
                    nos_north::tls::Datastore::Running,
                    &modifications,
                )
                .await?;
                if modifications.len() == 1
                    && modifications[0].device.is_none()
                {
                    match &modifications[0].target {
                        ModificationTarget::Edition(edition) => {
                            let (ned_updates, remaining) =
                                self.split_inventory_ned_edition(edition)?;
                            if !ned_updates.is_empty() {
                                if remaining.is_some() {
                                    return Err(mixed_service_edit_error());
                                }
                                return self.register_inventory_ned_plan(ned_updates, false);
                            }
                            let (onb_edits, remaining_after_onb) =
                                self.split_onboarding_edition(edition)?;
                            if !onb_edits.is_empty() {
                                if remaining_after_onb.is_some() {
                                    return Err(mixed_service_edit_error());
                                }
                                return self.register_onboarding_plan(onb_edits, false);
                            }
                        }
                        ModificationTarget::Wanted(wanted) => {
                            if let Some(ned_updates) =
                                self.extract_inventory_ned_wanted(wanted).await?
                            {
                                return self.register_inventory_ned_plan(ned_updates, false);
                            }
                            if let Some(onb_edits) =
                                self.extract_onboarding_wanted(wanted).await?
                            {
                                return self.register_onboarding_plan(onb_edits, false);
                            }
                        }
                    }
                }
                let (server_mods, device_mods): (Vec<_>, Vec<_>) =
                    modifications.into_iter().partition(|m| m.device.is_none());
                if server_mods.is_empty() {
                    if device_mods.len() > 1 {
                        return self.plan_multi_device(device_mods).await;
                    }
                    let modification =
                        device_mods
                            .into_iter()
                            .next()
                            .ok_or_else(|| NorthError::Usage {
                                message: "missing modification".to_owned(),
                            })?;
                    let id = modification.device.ok_or_else(|| NorthError::Usage {
                        message: "missing device".to_owned(),
                    })?;
                    let plan = self.server.compute_plan(&id, modification.target).await?;
                    let fingerprint = plan.fingerprint;
                    let empty = plan.is_empty();
                    return Ok(nos_north::tls::NorthPlan {
                        plan,
                        fingerprint,
                        devices: vec![id],
                        empty,
                    });
                }
                let has_ncs_services = self.schema_server.node("/tailf-ncs:services").is_ok();
                let mut combined_roots = Vec::new();
                for modification in server_mods {
                    match modification.target {
                        ModificationTarget::Edition(edition) => {
                            combined_roots.extend(edition.roots);
                        }
                        ModificationTarget::Wanted(tree) => {
                            if !has_ncs_services {
                                if !device_mods.is_empty() {
                                    return Err(NorthError::Usage {
                                        message: "an edit of the server tree cannot be combined with device edits in one plan"
                                            .to_owned(),
                                    });
                                }
                                return Err(NorthError::Protocol {
                                    error_type: nos_north::errors::ErrorType::Application,
                                    label: nos_north::errors::ErrorLabel::OperationNotSupported,
                                    path: None,
                                    message: "an edit of the server tree outside the services has no device to apply to; address /devices/device=<name>/config"
                                        .to_owned(),
                                    app_tag: None,
                                    info: Vec::new(),
                                });
                            }
                            let running = self.read_server_tree().await?;
                            let difference = nos_data::diff::diff(&running, &tree)
                                .map_err(|e| NorthError::Data(Box::new(e)))?;
                            combined_roots.extend(
                                difference
                                    .in_revision(nos_data::merge::Deletion::Delete)
                                    .roots,
                            );
                        }
                    }
                }
                let combined_edition = nos_data::merge::Edition {
                    schema: Arc::clone(&self.schema_server),
                    roots: combined_roots,
                };
                let (service_ed, server_cfg_ed) = self.split_service_edition(&combined_edition);
                if service_ed.is_none() && !has_ncs_services {
                    if !device_mods.is_empty() {
                        return Err(NorthError::Usage {
                            message: "an edit of the server tree cannot be combined with device edits in one plan"
                                .to_owned(),
                        });
                    }
                    return Err(NorthError::Protocol {
                        error_type: nos_north::errors::ErrorType::Application,
                        label: nos_north::errors::ErrorLabel::OperationNotSupported,
                        path: None,
                        message: "an edit of the server tree outside the services has no device to apply to; address /devices/device=<name>/config"
                            .to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    });
                }
                self.plan_direct_mixed_edition(
                    service_ed.as_ref(),
                    server_cfg_ed.as_ref(),
                    device_mods,
                )
                .await
            }
            .await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn prepare_candidate_plan(
        &self,
        identity: &nos_north::tls::Identity,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::NorthPlan> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = async {
                if self.is_private_session(identity.session) {
                    return self.prepare_private_candidate_plan(&identity).await;
                }
                self.keep_cluster_write()?;
                let _cycle = self.candidate_cycle.lock().await;
                self.verify_not_exclusively_locked(&identity)?;
                self.verify_candidate_lock(&identity)?;
                self.authorize_candidate_commit(&identity).await?;
                let candidates = self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .map(|(id, state)| (id.clone(), state.clone()))
                    .collect::<Vec<_>>();
                let mut candidates = candidates;
                candidates.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
                let service_pending = self
                    .service_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_some();
                if service_pending && let Some(plan) = self.plan_service_candidate().await? {
                    return Ok(plan);
                }
                let server_config_write = self.server_config_candidate_write().await?;
                if candidates.is_empty() && self.has_service_confirmation() {
                    // The commit that confirms a confirmed commit of services has nothing to write.
                    return self.register_service_plan(Vec::new(), true).await;
                }
                if candidates.is_empty() {
                    let pending_ned = self.pending_inventory_ned_updates();
                    if !pending_ned.is_empty() && server_config_write.is_none() {
                        return self.register_inventory_ned_plan(pending_ned, true);
                    }
                    let pending_onb = self.pending_onboarding_candidate();
                    let has_rollback_annexes = !self.rollback_annex_writes()?.is_empty();
                    if !pending_onb.is_empty()
                        && server_config_write.is_none()
                        && !has_rollback_annexes
                    {
                        return self.register_onboarding_plan(pending_onb, true);
                    }
                    if server_config_write.is_some() || has_rollback_annexes {
                        let plan = self.server_only_north_plan()?;
                        self.server_config_plans
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(plan.plan.id, server_config_write);
                        self.candidate_plan_texts
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(
                                plan.plan.id,
                                "server configuration will change\n".to_owned(),
                            );
                        return Ok(plan);
                    }
                    return Err(NorthError::Protocol {
                        error_type: nos_north::errors::ErrorType::Application,
                        label: nos_north::errors::ErrorLabel::OperationFailed,
                        path: None,
                        message: "candidate contains no device configuration".to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    });
                }
                let mut plans = Vec::with_capacity(candidates.len());
                for (id, state) in &candidates {
                    let schema = self.server.models(id).await?;
                    let current_base = self
                        .server
                        .store
                        .read_config(id, &schema)
                        .map_err(|e| NorthError::Storage(Box::new(e)))?
                        .map(|c| c.version);
                    if current_base != state.base {
                        return Err(candidate_expired_error());
                    }
                    plans.push(
                        self.server
                            .compute_plan(id, ModificationTarget::Wanted(state.tree.clone()))
                            .await?,
                    );
                }
                let plan = plans
                    .first()
                    .cloned()
                    .ok_or_else(|| unconnected_operation_error("empty candidate plan"))?;
                let id_plan = plan.id;
                let fingerprint = plan.fingerprint;
                let empty = plans.iter().all(Plan::is_empty);
                let text = plans
                    .iter()
                    .map(nos_north::sensitive::display_plan)
                    .collect::<Vec<_>>()
                    .join("\n");
                let plan_text = if let Some(bytes) = server_config_write {
                    self.server_config_plans
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(id_plan, Some(bytes));
                    format!("{text}server configuration will change\n")
                } else {
                    text
                };
                self.plans_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(
                        id_plan,
                        candidates.iter().map(|(id, _)| id.clone()).collect(),
                    );
                self.candidate_plan_texts
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(id_plan, plan_text);
                Ok(nos_north::tls::NorthPlan {
                    plan,
                    fingerprint,
                    devices: candidates.into_iter().map(|(id, _)| id).collect(),
                    empty,
                })
            }
            .await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn apply_plan(
        &self,
        identity: &nos_north::tls::Identity,
        plan: &nos_north::tls::NorthPlan,
        options: &nos_north::tls::NorthCommitOptions,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::NorthboundCommitResult> {
        let identity = identity.clone();
        let plan = plan.clone();
        let options = options.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = async {
                if self.is_private_plan(&plan.plan.id) {
                    return self.apply_private_plan(&identity, &plan, &options).await;
                }
                self.keep_cluster_write()?;
                self.verify_not_exclusively_locked(&identity)?;
                if let Some(queue_request) = options.commit_queue.clone()
                    && queue_request.dispatch != nos_txn::commit_queue::Dispatch::Bypass
                    && self.server.lsa_top().is_some()
                    && self
                        .plans_candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains_key(&plan.plan.id)
                {
                    let settings = self
                        .queue_settings
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    let policy = queue_request
                        .error_option
                        .unwrap_or(settings.default_error_option);
                    let request = nos_north::tls::QueuedCommitRequest {
                        error_option: match policy {
                            nos_txn::commit_queue::ErrorOption::Continue => {
                                nos_north::tls::LsaErrorOption::Continue
                            }
                            nos_txn::commit_queue::ErrorOption::Rollback => {
                                nos_north::tls::LsaErrorOption::Rollback
                            }
                            nos_txn::commit_queue::ErrorOption::Stop => {
                                nos_north::tls::LsaErrorOption::Stop
                            }
                        },
                        atomic: settings.default_mode == nos_txn::commit_queue::Mode::Atomic,
                        label: options.label.clone(),
                        comment: options.comment.clone(),
                    };
                    let item = self.lsa_commit_queued(&identity, request).await?;
                    return Ok(nos_north::tls::NorthboundCommitResult {
                        transaction: plan.plan.id,
                        queue_id: Some(item),
                        version: None,
                        plan_text: None,
                    });
                }
                let _cycle = if self
                    .plans_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains_key(&plan.plan.id)
                {
                    Some(self.candidate_cycle.lock().await)
                } else {
                    None
                };
                let candidate_ids = self
                    .plans_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&plan.plan.id)
                    .cloned();
                if self
                    .plans_candidate_expired
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(&plan.plan.id)
                {
                    return Err(candidate_expired_error());
                }
                if let Some(ids) = &candidate_ids {
                    self.verify_candidate_lock(&identity)?;
                    for id in ids {
                        let expected_base = self
                            .candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get(id)
                            .and_then(|state| state.base);
                        let schema = self.server.models(id).await?;
                        let current_base = self
                            .server
                            .store
                            .read_config(id, &schema)
                            .map_err(|e| NorthError::Storage(Box::new(e)))?
                            .map(|c| c.version);
                        if current_base != expected_base {
                            return Err(NorthError::Protocol {
                                error_type: nos_north::errors::ErrorType::Application,
                                label: nos_north::errors::ErrorLabel::OperationFailed,
                                path: None,
                                message: "candidate is based on a stale running".to_owned(),
                                app_tag: Some("candidate-perime".to_owned()),
                                info: Vec::new(),
                            });
                        }
                    }
                }
                if let Some(holder) = self
                    .northbound_locks
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&nos_north::tls::Datastore::Running)
                    .filter(|holder| Some(holder.session) != identity.session)
                    .cloned()
                {
                    return Err(NorthError::Protocol {
                        error_type: nos_north::errors::ErrorType::Protocol,
                        label: nos_north::errors::ErrorLabel::LockDenied,
                        path: None,
                        message: "the running datastore is locked by another session".to_owned(),
                        app_tag: None,
                        info: vec![("session-id".to_owned(), holder.session.to_string())],
                    });
                }
                if let Some(commit) = self.service_commit(&plan.plan.id) {
                    return self
                        .apply_service_commit(plan.plan.id, commit, &identity, &options)
                        .await;
                }
                if let Some(ned_plan) =
                    self.take_inventory_ned_plan(&plan.plan.id, options.without_effect)
                {
                    return self.apply_inventory_ned_plan(
                        plan.plan.id,
                        ned_plan,
                        &identity,
                        &options,
                    );
                }
                if let Some(onboarding_plan) =
                    self.take_onboarding_plan(&plan.plan.id, options.without_effect)
                {
                    return self.apply_onboarding_plan(
                        plan.plan.id,
                        onboarding_plan,
                        &identity,
                        &options,
                    );
                }
                if options.without_effect {
                    return Ok(nos_north::tls::NorthboundCommitResult {
                        transaction: plan.plan.id,
                        queue_id: None,
                        version: None,
                        plan_text: Some(
                            self.candidate_plan_texts
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .get(&plan.plan.id)
                                .cloned()
                                .unwrap_or_else(|| nos_north::sensitive::display_plan(&plan.plan)),
                        ),
                    });
                }
                let server_only_entry = if candidate_ids.is_none() {
                    self.server_config_plans
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&plan.plan.id)
                        .cloned()
                } else {
                    None
                };
                if let Some(maybe_bytes) = server_only_entry {
                    let kicker_before = self.server.running_server_kicker_tree().ok();
                    let mut annexes = self.rollback_annex_writes()?;
                    let had_rollback = !annexes.is_empty();
                    let has_explicit_server_candidate = self
                        .server_candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_some();
                    if let Some(bytes) = maybe_bytes
                        && (!had_rollback || has_explicit_server_candidate)
                    {
                        annexes.retain(|(k, _)| k != SERVER_CONFIG_ANNEX_KEY);
                        annexes.push((SERVER_CONFIG_ANNEX_KEY.to_owned(), Some(bytes.clone())));
                        let pool_writes = self
                            .server
                            .resource_pool_annex_writes_for_server_config(&bytes)?;
                        for (pool_key, pool_val) in pool_writes {
                            annexes.retain(|(k, _)| k != &pool_key);
                            annexes.push((pool_key, pool_val));
                        }
                    }
                    let transaction = self
                        .server
                        .schedule_transaction_with_annexes(Vec::new(), None, None, &annexes)
                        .await?;
                    let report = self
                        .server
                        .apply_transaction(
                            &transaction,
                            Some(transaction.fingerprint),
                            &options.message,
                            &identity.name,
                        )
                        .await?;
                    if had_rollback {
                        *self
                            .server
                            .memory_services
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = None;
                    }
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
                    self.server_config_plans
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&plan.plan.id);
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
                    return Ok(nos_north::tls::NorthboundCommitResult {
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
                    });
                }
                let confirmation = options.confirmed.as_ref();
                let multi_targets = self
                    .multi_plans
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&plan.plan.id)
                    .cloned();
                if multi_targets.is_none() && candidate_ids.is_none() && plan.devices.len() > 1 {
                    // A multi-device plan that is no longer known (already applied or dropped):
                    // applying only its first device would be wrong.
                    return Err(candidate_expired_error());
                }
                let targets = candidate_ids
                    .as_ref()
                    .map(|ids| {
                        let candidates = self
                            .candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        ids.iter()
                            .filter_map(|id| {
                                candidates.get(id).map(|state| {
                                    (id.clone(), ModificationTarget::Wanted(state.tree.clone()))
                                })
                            })
                            .collect::<Vec<_>>()
                    })
                    .or(multi_targets.clone())
                    .unwrap_or_else(|| {
                        vec![(
                            plan.plan.device.clone(),
                            ModificationTarget::Wanted(plan.plan.desired.clone()),
                        )]
                    });
                let mut annex_writes = if candidate_ids.is_some() {
                    self.rollback_annex_writes()?
                } else {
                    Vec::new()
                };
                let had_rollback = !annex_writes.is_empty();
                let has_explicit_server_candidate = self
                    .server_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_some();
                let server_candidate_bytes = if candidate_ids.is_some() {
                    self.server_config_plans
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&plan.plan.id)
                        .cloned()
                        .flatten()
                } else {
                    None
                };
                if let Some(bytes) = server_candidate_bytes
                    && (!had_rollback || has_explicit_server_candidate)
                {
                    annex_writes.retain(|(k, _)| k != SERVER_CONFIG_ANNEX_KEY);
                    annex_writes.push((SERVER_CONFIG_ANNEX_KEY.to_owned(), Some(bytes.clone())));
                    let pool_writes = self
                        .server
                        .resource_pool_annex_writes_for_server_config(&bytes)?;
                    for (pool_key, pool_val) in pool_writes {
                        annex_writes.retain(|(k, _)| k != &pool_key);
                        annex_writes.push((pool_key, pool_val));
                    }
                }
                let transaction = self
                    .server
                    .schedule_transaction_with_annexes(
                        targets,
                        confirmation.map(|confirmed| confirmed.timeout),
                        confirmation.and_then(|confirmed| confirmed.persist.clone()),
                        &annex_writes,
                    )
                    .await?;
                if let Some(ids) = &candidate_ids {
                    let candidates = self
                        .candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for device in &transaction.devices {
                        let expected_base = candidates
                            .get(&device.plan.device)
                            .and_then(|state| state.base);
                        if expected_base.unwrap_or(CommitNumber(0)) != device.plan.version_base {
                            return Err(candidate_expired_error());
                        }
                    }
                    if transaction.devices.len() != ids.len() {
                        return Err(candidate_expired_error());
                    }
                }
                let mut message = options.message.clone();
                if let Some(comment) = &options.comment {
                    message.push_str(&format!(" comment {comment}"));
                }
                if let Some(label) = &options.label {
                    message.push_str(&format!(" label {label}"));
                }
                let queue_settings = self
                    .queue_settings
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let transaction_devices = transaction
                    .devices
                    .iter()
                    .map(|device| device.sequence.device.clone())
                    .collect::<Vec<_>>();
                let configured_queues = self.configured_commit_queue_devices(
                    &transaction_devices,
                    queue_settings.activated_by_default,
                )?;
                let (queue_request, queued_devices) = match options.commit_queue.clone() {
                    Some(request)
                        if request.dispatch != nos_txn::commit_queue::Dispatch::Bypass =>
                    {
                        (
                            Some(request),
                            transaction_devices.iter().cloned().collect::<BTreeSet<_>>(),
                        )
                    }
                    Some(request) => (Some(request), BTreeSet::new()),
                    None if !configured_queues.is_empty() => (
                        Some(nos_north::tls::NorthCommitQueueOptions {
                            dispatch: nos_txn::commit_queue::Dispatch::Asynchronous,
                            timeout: None,
                            error_option: None,
                            services: Vec::new(),
                        }),
                        configured_queues,
                    ),
                    None => (None, BTreeSet::new()),
                };
                let bypass_queue = if queue_request.as_ref().is_some_and(|request| {
                    request.dispatch == nos_txn::commit_queue::Dispatch::Bypass
                }) {
                    Some(self.lower_queue().await?)
                } else {
                    None
                };
                let _bypass_guard = if let Some(lower) = bypass_queue.as_ref() {
                    Some(lower.deposit_lock.lock().await)
                } else {
                    None
                };
                if let Some(lower) = bypass_queue.as_ref() {
                    let affected = transaction
                        .devices
                        .iter()
                        .map(|device| &device.sequence.device)
                        .collect::<BTreeSet<_>>();
                    for item in lower
                        .queue
                        .list_entries(nos_txn::commit_queue::QueueFilter::default())
                        .map_err(lsa_queue_error)?
                    {
                        if item.devices.iter().any(|device| affected.contains(device)) {
                            return Err(lsa_queue_error(
                                nos_txn::errors::CommitQueueError::BypassConflict { id: item.id },
                            ));
                        }
                    }
                }
                if let Some(queue_request) = queue_request
                    && queue_request.dispatch != nos_txn::commit_queue::Dispatch::Bypass
                    && !transaction.devices.is_empty()
                {
                    let mut queue_transaction = transaction.clone();
                    queue_transaction
                        .devices
                        .retain(|device| queued_devices.contains(&device.sequence.device));
                    let mut direct_transaction = transaction.clone();
                    direct_transaction
                        .devices
                        .retain(|device| !queued_devices.contains(&device.sequence.device));
                    direct_transaction.annexes.clear();
                    let direct_result = if direct_transaction.devices.is_empty() {
                        Ok(None)
                    } else {
                        self.server
                            .apply_transaction(
                                &direct_transaction,
                                Some(transaction.fingerprint),
                                &message,
                                &identity.name,
                            )
                            .await
                            .map(Some)
                    };
                    let queue_before = self
                        .operational_queue_state_tree(&self.schema_server)
                        .await
                        .ok();
                    let (queue_id, finished) = self
                        .deposit_device_transaction(
                            queue_transaction,
                            &identity.name,
                            &message,
                            queue_request,
                        )
                        .await?;
                    if let Some(before) = queue_before
                        && let Ok(after) =
                            self.operational_queue_state_tree(&self.schema_server).await
                    {
                        self.server.publish_operational_changes(
                            &before,
                            &after,
                            format!("commit-queue-{queue_id}"),
                        );
                    }
                    if let Some(item) = &finished
                        && let Some((device, reason)) = item.failed_items.first()
                    {
                        return Err(lsa_queue_error(
                            nos_txn::errors::CommitQueueError::SendFailed {
                                device: device.clone(),
                                reason: reason.clone(),
                            },
                        ));
                    }
                    if multi_targets.is_some() {
                        self.multi_plans
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&plan.plan.id);
                        self.candidate_plan_texts
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&plan.plan.id);
                    }
                    if let Some(ids) = candidate_ids {
                        let mut candidates = self
                            .candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        for id in ids {
                            candidates.remove(&id);
                        }
                        if had_rollback {
                            *self
                                .server
                                .memory_services
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner) = None;
                        }
                        self.rollback_annexes
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clear();
                        self.plans_candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&plan.plan.id);
                        self.candidate_plan_texts
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&plan.plan.id);
                        self.plans_candidate_expired
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(plan.plan.id);
                    }
                    let server_config_committed = self
                        .server_config_plans
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&plan.plan.id)
                        .is_some();
                    if server_config_committed {
                        *self
                            .server_candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = None;
                        *self
                            .server
                            .server_candidate_data
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = None;
                    }
                    direct_result?;
                    return Ok(nos_north::tls::NorthboundCommitResult {
                        transaction: plan.plan.id,
                        queue_id: Some(queue_id),
                        version: None,
                        plan_text: None,
                    });
                }
                let report = self
                    .server
                    .apply_transaction(
                        &transaction,
                        Some(transaction.fingerprint),
                        &message,
                        &identity.name,
                    )
                    .await?;
                if multi_targets.is_some() {
                    self.multi_plans
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&plan.plan.id);
                    self.candidate_plan_texts
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&plan.plan.id);
                }
                if let Some(ids) = candidate_ids {
                    let mut candidates = self
                        .candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for id in ids {
                        candidates.remove(&id);
                    }
                    self.rollback_annexes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clear();
                    self.plans_candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&plan.plan.id);
                    self.candidate_plan_texts
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&plan.plan.id);
                    self.plans_candidate_expired
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(plan.plan.id);
                }
                let server_config_committed = self
                    .server_config_plans
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&plan.plan.id)
                    .is_some();
                if server_config_committed {
                    *self
                        .server_candidate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = None;
                    *self
                        .server
                        .server_candidate_data
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = None;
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
                Ok(nos_north::tls::NorthboundCommitResult {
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
                })
            }
            .await;
            let transaction_id = outcome
                .as_ref()
                .ok()
                .map(|outcome| outcome.transaction.to_string());
            if let Err(NorthError::Transaction(transaction)) = &outcome
                && let nos_txn::errors::TxnError::DeviceValidationDenied { device, report } =
                    transaction.as_ref()
            {
                tracing::warn!(device = %device, errors = %report, "device configuration validation refused");
            }
            if !options.without_effect && !plan.empty {
                crate::observability::observer_transaction_j2(outcome.is_ok(), start.elapsed());
            }
            observe_listener_call(&identity, &outcome, start, transaction_id);
            outcome
        })
    }

    fn modify_candidate(
        &self,
        identity: &nos_north::tls::Identity,
        modifications: Vec<nos_north::tls::NorthboundModification>,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = async {
                if self.is_private_session(identity.session) {
                    return self.modify_private_candidate(&identity, modifications).await;
                }
                self.keep_cluster_write()?;
                let _cycle = self.candidate_cycle.lock().await;
                self.verify_not_exclusively_locked(&identity)?;
                self.verify_candidate_lock(&identity)?;
                if modifications.is_empty() {
                    return Ok(());
                }
                self.authorize_modifications(
                    &identity,
                    nos_north::tls::Datastore::Candidate,
                    &modifications,
                )
                .await?;
                let mut candidates = self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let mut modifications = modifications;
                for modification in &mut modifications {
                    if modification.device.is_some() {
                        continue;
                    }
                    let ModificationTarget::Edition(edition) = &modification.target else {
                        continue;
                    };
                    let (ned_updates, remaining_after_ned) =
                        self.split_inventory_ned_edition(edition)?;
                    let mut handled_ned = false;
                    if !ned_updates.is_empty() {
                        let mut pending = self
                            .inventory_ned_candidate
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        for (device_id, ned_id) in ned_updates {
                            pending.insert(device_id, ned_id);
                        }
                        handled_ned = true;
                    }
                    let Some(edition_after_ned) = remaining_after_ned.as_ref() else {
                        if handled_ned {
                            modification.target =
                                ModificationTarget::Edition(nos_data::merge::Edition {
                                    schema: Arc::clone(&edition.schema),
                                    roots: Vec::new(),
                                });
                        }
                        continue;
                    };
                    let (onb_edits, remaining_after_onb) =
                        self.split_onboarding_edition(edition_after_ned)?;
                    let mut handled_onb = false;
                    if !onb_edits.is_empty() {
                        self.absorb_onboarding_candidate(onb_edits);
                        handled_onb = true;
                    }
                    let Some(edition_ref) = remaining_after_onb.as_ref() else {
                        if handled_ned || handled_onb {
                            modification.target =
                                ModificationTarget::Edition(nos_data::merge::Edition {
                                    schema: Arc::clone(&edition.schema),
                                    roots: Vec::new(),
                                });
                        }
                        continue;
                    };
                    let (service, other) = self.split_service_edition(edition_ref);
                    let has_ncs_services = self.schema_server.node("/tailf-ncs:services").is_ok();
                    if service.is_none() && other.is_some() && !has_ncs_services {
                        // Compatibility for a server schema that is only a device schema: an
                        // unqualified edit still targets its equipment candidate. In an NSO-shaped
                        // schema, unmatched data belongs to the server configuration candidate.
                        continue;
                    }
                    let handled = handled_ned || handled_onb || service.is_some() || other.is_some();
                    if let Some(service) = service {
                        self.edit_service_candidate(&service)?;
                    }
                    if let Some(other) = other {
                        self.edit_server_candidate(&other)?;
                    }
                    if !handled {
                        continue;
                    }
                    modification.target = ModificationTarget::Edition(nos_data::merge::Edition {
                        schema: Arc::clone(&edition.schema),
                        roots: Vec::new(),
                    });
                }
                modifications.retain(|modification| {
                    !(modification.device.is_none()
                        && matches!(&modification.target, ModificationTarget::Edition(e) if e.roots.is_empty()))
                });
                if modifications.is_empty() {
                    self.invalidate_candidate_plans();
                    return Ok(());
                }
                for modification in modifications {
                    let id = match modification.device {
                        Some(id) => id,
                        None => {
                            let present = candidates
                                .keys()
                                .min_by(|a, b| a.as_str().cmp(b.as_str()))
                                .cloned();
                            match present {
                                Some(id) => id,
                                None => self
                                    .server
                                    .list_devices()
                                    .await?
                                    .into_iter()
                                    .map(|e| e.id)
                                    .min_by(|a, b| a.as_str().cmp(b.as_str()))
                                    .ok_or_else(|| {
                                        unconnected_operation_error("candidate without device")
                                    })?,
                            }
                        }
                    };
                    let mut state = match candidates.get(&id).cloned() {
                        Some(state) => state,
                        None => self.load_candidate(&id).await?,
                    };
                    match modification.target {
                        ModificationTarget::Wanted(tree) => {
                            if tree.fingerprint_schema() == state.tree.fingerprint_schema() {
                                state.tree = tree;
                            } else {
                                let mut converted = DataTree::new(Arc::clone(state.tree.schema()));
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
                                state.tree = converted;
                            }
                        }
                        ModificationTarget::Edition(edition) => {
                            let converted_revision =
                                if edition.fingerprint_schema() == state.tree.fingerprint_schema() {
                                    edition
                                } else {
                                    nos_data::merge::Edition {
                                        schema: Arc::clone(state.tree.schema()),
                                        roots: edition.roots,
                                    }
                                };
                            nos_data::merge::apply_edition(
                                &mut state.tree,
                                &converted_revision,
                                nos_data::merge::DefaultOperation::Merge,
                            )
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                        }
                    }
                    candidates.insert(id, state);
                }
                *self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = candidates;
                self.invalidate_candidate_plans();
                Ok(())
            }
            .await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn validate(
        &self,
        identity: &nos_north::tls::Identity,
        datastore: nos_north::tls::Datastore,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        Box::pin(async move {
            if datastore != nos_north::tls::Datastore::Candidate {
                self.keep_cluster_write()?;
            }
            let outcome = if datastore == nos_north::tls::Datastore::Candidate
                && self.is_private_session(identity.session)
            {
                self.validate_private_candidate(&identity).await
            } else if datastore == nos_north::tls::Datastore::Candidate {
                let candidates = self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .map(|(device, state)| (device.as_str().to_owned(), state.tree.clone()))
                    .collect::<Vec<_>>();
                let trees = if candidates.is_empty() {
                    vec![("server".to_owned(), self.read_server_tree().await?)]
                } else {
                    candidates
                };
                let mut error = None;
                for (device, tree) in trees {
                    if let Err(report) = nos_data::validation::validate(
                        &tree,
                        &nos_data::validation::OptionsValidation::default(),
                    ) {
                        error = Some(NorthError::Protocol {
                            error_type: nos_north::errors::ErrorType::Application,
                            label: nos_north::errors::ErrorLabel::OperationFailed,
                            path: report.errors.first().map(|error| error.path.to_string()),
                            message: validation_report_message(
                                &format!("device {device} validation refused"),
                                &report,
                            ),
                            app_tag: None,
                            info: Vec::new(),
                        });
                        break;
                    }
                }
                let server_candidate = self
                    .server_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let service_candidate = self
                    .service_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let server_check = if let Some(state) = server_candidate {
                    self.validate_server_config_tree(&state.tree, service_candidate.as_ref())
                        .await
                        .map(|_| ())
                } else {
                    Ok(())
                };
                let service_check = self.validate_service_candidate().await;
                server_check
                    .and(service_check)
                    .and_then(|()| error.map_or(Ok(()), Err))
            } else {
                let tree = self.read_server_tree().await?;
                nos_data::validation::validate(
                    &tree,
                    &nos_data::validation::OptionsValidation::default(),
                )
                .map_err(|report| NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Application,
                    label: nos_north::errors::ErrorLabel::OperationFailed,
                    path: report.errors.first().map(|error| error.path.to_string()),
                    message: validation_report_message("server validation refused", &report),
                    app_tag: None,
                    info: Vec::new(),
                })
            };
            observe_listener_call(&identity, &outcome, std::time::Instant::now(), None);
            outcome
        })
    }

    fn cancel_candidate(
        &self,
        identity: &nos_north::tls::Identity,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        Box::pin(async move {
            if self.is_private_session(identity.session) {
                return self.reset_private_candidate(&identity).await;
            }
            let _cycle = self.candidate_cycle.lock().await;
            self.verify_candidate_lock(&identity)?;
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
            *self
                .onboarding_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner) =
                onboarding::OnboardingCandidateState::default();
            self.clear_service_candidate();
            self.invalidate_candidate_plans();
            Ok(())
        })
    }

    fn set_lock(
        &self,
        identity: &nos_north::tls::Identity,
        datastore: nos_north::tls::Datastore,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        Box::pin(async move {
            self.keep_cluster_write()?;
            let Some(session) = identity.session else {
                return Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Protocol,
                    label: nos_north::errors::ErrorLabel::OperationFailed,
                    path: None,
                    message: "a datastore lock requires a session".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                });
            };
            let mut locks = self
                .northbound_locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(holder) = locks.get(&datastore) {
                return Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Protocol,
                    label: nos_north::errors::ErrorLabel::LockDenied,
                    path: None,
                    message: "the datastore is already locked".to_owned(),
                    app_tag: None,
                    info: vec![("session-id".to_owned(), holder.session.to_string())],
                });
            }
            locks.insert(
                datastore,
                nos_north::tls::NorthboundLock {
                    datastore,
                    session,
                    user: identity.name,
                },
            );
            Ok(())
        })
    }

    fn release_lock(
        &self,
        identity: &nos_north::tls::Identity,
        datastore: nos_north::tls::Datastore,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        Box::pin(async move {
            let Some(session) = identity.session else {
                return Err(unconnected_operation_error("lock release without session"));
            };
            let mut locks = self
                .northbound_locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match locks.get(&datastore) {
                Some(holder) if holder.session == session => {
                    locks.remove(&datastore);
                    Ok(())
                }
                Some(holder) => Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Protocol,
                    label: nos_north::errors::ErrorLabel::LockDenied,
                    path: None,
                    message: "the session does not hold the lock".to_owned(),
                    app_tag: None,
                    info: vec![("session-id".to_owned(), holder.session.to_string())],
                }),
                None => Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Protocol,
                    label: nos_north::errors::ErrorLabel::LockDenied,
                    path: None,
                    message: "the datastore is not locked".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                }),
            }
        })
    }

    fn session_terminated(&self, session: u32) -> nos_north::tls::FutureCore<'_, ()> {
        Box::pin(async move {
            self.cleanup_session_f1(session).await?;
            self.northbound_locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|_, lock| lock.session != session);
            if !self.stop_progress.load(Ordering::SeqCst) {
                self.end_service_confirmations(session).await?;
            }
            let transaction = self
                .confirmations_session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&session);
            if let Some((id, author)) =
                transaction.filter(|_| !self.stop_progress.load(Ordering::SeqCst))
            {
                self.server
                    .cancel_transaction_with_message(
                        Some(id),
                        None,
                        "netconf session_terminee",
                        &author,
                    )
                    .await?;
            }
            Ok(())
        })
    }

    fn holding_lock(
        &self,
        datastore: nos_north::tls::Datastore,
    ) -> nos_north::tls::FutureCore<'_, Option<nos_north::tls::NorthboundLock>> {
        Box::pin(async move {
            Ok(self
                .northbound_locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&datastore)
                .cloned())
        })
    }

    fn confirmation_state(
        &self,
    ) -> nos_north::tls::FutureCore<'_, Option<nos_north::tls::NorthConfirmationState>> {
        Box::pin(async move {
            if let Some(state) = self.pending_service_confirmation() {
                return Ok(Some(state));
            }
            let states = self.server.transaction_states().await?;
            let session_bound: BTreeSet<nos_txn::tracked::IdTransaction> = self
                .confirmations_session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .map(|(id, _)| *id)
                .collect();
            let now = now().0;
            Ok(states.into_iter().find_map(|state| {
                if !matches!(state.state, nos_txn::confirmed::ConfirmationState::Waiting) {
                    return None;
                }
                let remaining_ms = state.brand.until.0.saturating_sub(now);
                let persist =
                    (!session_bound.contains(&state.brand.id)).then_some(state.brand.token);
                Some(nos_north::tls::NorthConfirmationState {
                    persist,
                    seconds_remaining: remaining_ms.saturating_add(999) / 1000,
                    user: state.author,
                })
            }))
        })
    }

    fn confirm(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        let persist_id = persist_id.map(str::to_owned);
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = async {
                self.keep_cluster_write()?;
                if self.confirm_service(&identity, persist_id.as_deref())? {
                    return Ok(());
                }
                let session_slot = self
                    .validate_northbound_confirmation(&identity, persist_id.as_deref())
                    .await?;
                self.server
                    .confirm_transaction(
                        None,
                        persist_id.as_deref(),
                        Some(&format!("{} confirm", identity.listener.name())),
                        &identity.name,
                    )
                    .await?;
                if let Some(slot) = session_slot.or(identity.session) {
                    self.confirmations_session
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&slot);
                }
                Ok(())
            }
            .await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn cancel_confirmation(
        &self,
        identity: &nos_north::tls::Identity,
        persist_id: Option<&str>,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        let persist_id = persist_id.map(str::to_owned);
        Box::pin(async move {
            self.keep_cluster_write()?;
            if self
                .cancel_service_confirmation(&identity, persist_id.as_deref())
                .await?
            {
                return Ok(());
            }
            let session_slot = self
                .validate_northbound_confirmation(&identity, persist_id.as_deref())
                .await?;
            self.server
                .cancel_transaction_with_message(
                    None,
                    persist_id.as_deref(),
                    &format!("{} annuler_confirmation", identity.listener.name()),
                    &identity.name,
                )
                .await?;
            if let Some(slot) = session_slot.or(identity.session) {
                self.confirmations_session
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&slot);
            }
            Ok(())
        })
    }

    fn execute_operation(
        &self,
        identity: &nos_north::tls::Identity,
        device: Option<&DeviceId>,
        entry: nos_data::codec_json::OperationTree,
    ) -> nos_north::tls::FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
        let identity = identity.clone();
        let device = device.cloned();
        let name = entry.operation.steps().last().map(|e| e.name.clone());
        let op_module = entry
            .operation
            .steps()
            .last()
            .and_then(|e| e.module.clone());
        let id_path = entry
            .operation
            .steps()
            .iter()
            .find_map(|e| match &e.predicate {
                nos_data::path::Predicate::Keys(keys) => keys
                    .iter()
                    .find(|(name, _)| name == "name")
                    .and_then(|(_, value)| DeviceId::new(value).ok()),
                _ => None,
            });
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = async {
                let Some(name) = name else {
                    return Err(unconnected_operation_error("RPC/action without name"));
                };
                let op_target = match &device {
                    Some(dev_id) => nos_north::tls::NorthboundTarget::Device {
                        id: dev_id.clone(),
                        path: entry.operation.clone(),
                    },
                    None => nos_north::tls::NorthboundTarget::Server(entry.operation.clone()),
                };
                nos_north::tls::Core::authorize(
                    self,
                    &identity,
                    nos_north::tls::AccessAction::Execution,
                    &op_target,
                )?;
                if entry
                    .operation
                    .steps()
                    .iter()
                    .any(|step| step.name == "commit-queue")
                {
                    use nos_north::tls::CommitQueueOperation;
                    let queue_id = entry.operation.steps().iter().find_map(|step| {
                        let nos_data::path::Predicate::Keys(keys) = &step.predicate else {
                            return None;
                        };
                        keys.iter()
                            .find(|(key, _)| key == "id")
                            .and_then(|(_, value)| value.parse::<u64>().ok())
                    });
                    let input_devices = || {
                        operation_values(&entry, "device")
                            .into_iter()
                            .map(|value| {
                                DeviceId::new(&value.canonical_form()).map_err(|_| {
                                    NorthError::Usage {
                                        message: "invalid commit queue device identifier"
                                            .to_owned(),
                                    }
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()
                    };
                    let timeout = || -> Result<Duration, NorthError> {
                        let Some(value) = operation_values(&entry, "timeout").into_iter().next()
                        else {
                            return Ok(Duration::from_secs(30));
                        };
                        let seconds = value
                            .canonical_form()
                            .parse::<u64>()
                            .ok()
                            .filter(|seconds| (1..=86_400).contains(seconds))
                            .ok_or_else(|| NorthError::Usage {
                                message: "commit queue timeout must be 1 to 86400 seconds"
                                    .to_owned(),
                            })?;
                        Ok(Duration::from_secs(seconds))
                    };
                    let operation = match name.as_str() {
                        "lock" => CommitQueueOperation::Lock(queue_id.ok_or_else(|| {
                            unconnected_operation_error("queue-item action without an item id")
                        })?),
                        "unlock" => CommitQueueOperation::Unlock(queue_id.ok_or_else(|| {
                            unconnected_operation_error("queue-item action without an item id")
                        })?),
                        "delete" => CommitQueueOperation::Delete(queue_id.ok_or_else(|| {
                            unconnected_operation_error("queue-item action without an item id")
                        })?),
                        "prune" => CommitQueueOperation::Prune {
                            id: queue_id.ok_or_else(|| {
                                unconnected_operation_error("queue-item action without an item id")
                            })?,
                            devices: input_devices()?,
                        },
                        "purge" => CommitQueueOperation::Purge(input_devices()?),
                        "clear" => CommitQueueOperation::Clear,
                        "wait-until-completed" => CommitQueueOperation::Wait {
                            id: queue_id.ok_or_else(|| {
                                unconnected_operation_error("queue-item action without an item id")
                            })?,
                            timeout: timeout()?,
                        },
                        "wait-until-empty" => CommitQueueOperation::WaitEmpty {
                            timeout: timeout()?,
                        },
                        _ => return Err(unconnected_operation_error("unknown commit queue action")),
                    };
                    self.commit_queue_operation_internal(operation).await?;
                    return Ok(None);
                }
                if device.is_none()
                    && matches!(op_module.as_deref(), None | Some("nos-cluster"))
                {
                    let cluster_name = self
                        .cluster_name
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    if let Some(out) = crate::cluster_admin::execute_cluster_yang_rpc(
                        &self.schema_server,
                        self.cluster_node().as_ref(),
                        &cluster_name,
                        &entry,
                    )
                    .await
                    .map_err(|e| self.enrich_cluster_redirect_error(e))?
                    {
                        return Ok(out);
                    }
                }
                if device.is_none()
                    && matches!(op_module.as_deref(), None | Some("nos-server"))
                    && matches!(name.as_str(), "commit-queue-list" | "commit-queue-action")
                {
                    return self
                        .execute_commit_queue_rpc(&identity, &name, &entry)
                        .await;
                }
                if device.is_none()
                    && matches!(op_module.as_deref(), None | Some("nos-server"))
                    && matches!(
                        name.as_str(),
                        "service-check-sync"
                            | "service-redeploy"
                            | "service-undeploy"
                            | "service-get-modifications"
                    )
                {
                    return self
                        .execute_service_day2_rpc(&identity, &name, &entry)
                        .await;
                }
                if device.is_none()
                    && matches!(op_module.as_deref(), None | Some("nos-resource-manager"))
                    && matches!(
                        name.as_str(),
                        "allocate-id" | "allocate-ip" | "release-allocation"
                    )
                {
                    return self
                        .execute_resource_manager_rpc(&identity, &name, &entry)
                        .await;
                }
                let id = device.or(id_path);
                if let Some(output) = self
                    .try_execute_onboarding_operation(
                        &identity,
                        id.as_ref(),
                        op_module.as_deref(),
                        &name,
                        &entry,
                    )
                    .await?
                {
                    return Ok(output);
                }
                match name.as_str() {
                    "sync-from" => {
                        self.keep_cluster_write()?;
                        let id = id.ok_or_else(|| {
                            unconnected_operation_error("sync-from without device")
                        })?;
                        self.server.sync_from(&id, &identity.name).await?;
                        action_result_sync(&entry, &id, true)
                    }
                    "check-sync" | "compare-config" => {
                        let id =
                            id.ok_or_else(|| unconnected_operation_error("action without device"))?;
                        let report = self.server.verify_drifts(&id).await?;
                        if name == "check-sync" {
                            action_result_sync(&entry, &id, report.in_phase())
                        } else {
                            let diff_text =
                                self.sanitized_drift_text(&identity, &id, &report).await?;
                            action_result_compares(&entry, diff_text)
                                .ok_or_else(|| {
                                    unconnected_operation_error(
                                        "compare-config : the YANG output contains no recognized text leaf",
                                    )
                                })
                                .map(Some)
                        }
                    }
                    "migrate" => {
                        let new_ned_id = operation_values(&entry, "new-ned-id")
                            .first()
                            .map(nos_data::value::DataValue::canonical_form)
                            .ok_or_else(|| unconnected_operation_error("new-ned-id is required"))?;
                        let has_flag = |flag: &str| {
                            operation_values(&entry, flag)
                                .iter()
                                .any(|value| matches!(value, nos_data::value::DataValue::Empty))
                        };
                        self.keep_cluster_write()?;
                        let ids = if let Some(id) = id {
                            vec![id]
                        } else {
                            let old_ned_id_input = operation_values(&entry, "old-ned-id")
                                .first()
                                .map(nos_data::value::DataValue::canonical_form)
                                .ok_or_else(|| {
                                    unconnected_operation_error(
                                        "old-ned-id is required for bulk migration",
                                    )
                                })?;
                            let old_ned_id = self.server.canonical_ned_id(&old_ned_id_input)?;
                            let selected = operation_values(&entry, "device")
                                .into_iter()
                                .filter_map(|value| DeviceId::new(&value.canonical_form()).ok())
                                .collect::<Vec<_>>();
                            if selected.is_empty() {
                                Inventory::on(&self.server.store)
                                    .list_entries()
                                    .map_err(|error| NorthError::Device(Box::new(error)))?
                                    .into_iter()
                                    .filter_map(|record| {
                                        let current = Inventory::on(&self.server.store)
                                            .ned_id(&record.id)
                                            .ok()
                                            .flatten()?;
                                        (current == old_ned_id).then_some(record.id)
                                    })
                                    .collect()
                            } else {
                                for selected_id in &selected {
                                    let current = Inventory::on(&self.server.store)
                                        .ned_id(selected_id)
                                        .map_err(|error| NorthError::Device(Box::new(error)))?;
                                    if current.as_deref() != Some(old_ned_id.as_str()) {
                                        return Err(unconnected_operation_error(
                                            "old-ned-id does not match a selected device",
                                        ));
                                    }
                                }
                                selected
                            }
                        };
                        let mut report = nos_devices::migration::MigrationReport {
                            modified_paths: Vec::new(),
                            affected_services: Vec::new(),
                            info: None,
                            dry_run: has_flag("dry-run"),
                            migrate_result: Vec::new(),
                        };
                        for id in ids {
                            let result = self
                                .server
                                .migrate_device(
                                    &id,
                                    &new_ned_id,
                                    has_flag("dry-run"),
                                    has_flag("no-networking"),
                                    has_flag("verbose"),
                                    &identity.name,
                                )
                                .await?;
                            report.modified_paths.extend(result.modified_paths);
                            report.affected_services.extend(result.affected_services);
                            report
                                .migrate_result
                                .push(nos_devices::migration::MigrationDeviceResult {
                                    device: id.to_string(),
                                    result: true,
                                    info: result.info.unwrap_or_else(|| {
                                        if has_flag("dry-run") {
                                            "dry-run".to_owned()
                                        } else {
                                            "migrated".to_owned()
                                        }
                                    }),
                                });
                        }
                        report.affected_services.sort();
                        report.affected_services.dedup();
                        report.info = (!has_flag("dry-run"))
                            .then(|| "affected services should be re-deployed".to_owned());
                        action_result_migrate(&entry, &report)
                    }
                    "sync-to" => Err(unconnected_operation_error("sync-to : no J1-J3 command")),
                    _ => {
                        if let Some(out) = self.execute_adapter_action(id.as_ref(), &entry).await? {
                            return Ok(out);
                        }
                        if let Some(out) = self.execute_python_action(&identity, &entry).await? {
                            return Ok(out);
                        }
                        Err(unconnected_operation_error("RPC/action not connected"))
                    }
                }
            }
            .await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn source_module(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> nos_north::tls::FutureCore<'_, String> {
        let name = name.to_owned();
        let revision = revision.map(str::to_owned);
        Box::pin(async move {
            let in_schema = self.schema_server.module_ref(&name);
            let exact = revision
                .as_ref()
                .and_then(|r| self.sources_yang.get(&(name.clone(), Some(r.clone()))));
            if let Some(text) = exact {
                return Ok(text.clone());
            }
            let module = match (&revision, in_schema) {
                (Some(r), Some(module)) if module.revision.as_deref() == Some(r.as_str()) => module,
                (None, Some(module)) => module,
                _ => {
                    return Err(unconnected_operation_error(
                        "get-schema : module/revision missing from the loaded schema",
                    ));
                }
            };
            if let Some(text) = self
                .sources_yang
                .get(&(name.clone(), module.revision.clone()))
                .or_else(|| self.sources_yang.get(&(name.clone(), None)))
            {
                return Ok(text.clone());
            }
            self.schema_server
                .module_yang(&name)
                .map_err(|error| NorthError::Usage {
                    message: format!("get-schema : {error}"),
                })
        })
    }

    fn history_log(
        &self,
        identity: &nos_north::tls::Identity,
        limit: usize,
    ) -> nos_north::tls::FutureCore<'_, Vec<CommitSummary>> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.server.log(None).await.map(|mut log| {
                log.truncate(limit);
                log
            });
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn rollback_candidate(
        &self,
        identity: &nos_north::tls::Identity,
        target: CommitNumber,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        Box::pin(async move {
            if self.is_private_session(identity.session) {
                return self.rollback_private_candidate(&identity, target).await;
            }
            self.keep_cluster_write()?;
            let _cycle = self.candidate_cycle.lock().await;
            self.verify_not_exclusively_locked(&identity)?;
            self.verify_candidate_lock(&identity)?;
            let prepared = self
                .server
                .store
                .prepare_return(
                    target,
                    &nos_store::returned::ReturnScope::All,
                    &*self.server,
                )
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            // The device configurations go back to `target`; the service instances (memory and data
            // annexes) written since then must go back in the same commit, or they would describe
            // changes that no longer exist. Other annexes (audit trail, queues) are history: left alone.
            let annexes = self
                .server
                .store
                .prepare_annex_return(
                    target,
                    &[
                        MEMORY_ANNEX_PREFIX,
                        DATA_ANNEX_PREFIX,
                        nos_services::memory::PROPERTIES_ANNEX_PREFIX,
                        nos_services::resource_manager::store::RM_ID_POOL_ANNEX_PREFIX,
                        nos_services::resource_manager::store::RM_IP_POOL_ANNEX_PREFIX,
                        SERVER_CONFIG_ANNEX_KEY,
                    ],
                    &*self.server,
                )
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            self.authorize_rollback(&identity, &prepared, !annexes.is_empty())
                .await?;
            *self
                .rollback_annexes
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = annexes;
            {
                let mut candidates = self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for rollback in prepared.devices {
                    candidates.insert(
                        rollback.device,
                        CandidateState {
                            base: Some(rollback.current_version),
                            tree: rollback.target,
                        },
                    );
                }
            }
            self.invalidate_candidate_plans();
            Ok(())
        })
    }

    fn authorize(
        &self,
        identity: &nos_north::tls::Identity,
        action: nos_north::tls::AccessAction,
        target: &nos_north::tls::NorthboundTarget,
    ) -> Result<(), NorthError> {
        // Without a `nacm:` section every authenticated account is authorized, as before. With one,
        // the data rules of RFC 8341 decide (see `NacmEquipements::authorize_data`).
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(());
        };
        nacm.authorize_data(identity, action, target)
            .inspect_err(|_| {
                crate::observability::observe_nacm_denial(match identity.listener {
                    nos_north::tls::Listener::Restconf => "restconf",
                    nos_north::tls::Listener::Netconf => "netconf",
                    nos_north::tls::Listener::JsonRpc => "jsonrpc",
                    nos_north::tls::Listener::Cli => "cli",
                    nos_north::tls::Listener::Mcp => "mcp",
                });
            })
    }

    fn authorize_crud(
        &self,
        identity: &nos_north::tls::Identity,
        access: nos_north::nacm::AccessType,
        target: &nos_north::tls::NorthboundTarget,
        schema: Option<&YangContext>,
    ) -> Result<(), NorthError> {
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(());
        };
        nacm.authorize_node_change(identity, target.device(), target.path(), access, schema)
            .inspect_err(|_| self.observe_nacm_listener(identity))
    }

    fn authorize_may_write(
        &self,
        identity: &nos_north::tls::Identity,
        target: &nos_north::tls::NorthboundTarget,
    ) -> Result<(), NorthError> {
        let Some(nacm) = &self.nacm_equipements else {
            return Ok(());
        };
        if nacm.may_write_any_descendant(identity, target) {
            Ok(())
        } else {
            self.observe_nacm_listener(identity);
            Err(NorthError::Protocol {
                error_type: nos_north::errors::ErrorType::Application,
                label: nos_north::errors::ErrorLabel::AccessDenied,
                path: None,
                message: "access denied".to_owned(),
                app_tag: None,
                info: Vec::new(),
            })
        }
    }

    fn schema_text_served(&self, module: &str) -> bool {
        // A loaded module is downloadable from its retained source or from libyang's compiled
        // schema printer. Unknown and non-implemented modules are not advertised.
        self.schema_server.module_ref(module).is_some()
            && (self.sources_yang.keys().any(|(name, _)| name == module)
                || self.schema_server.module_yang(module).is_ok())
    }

    fn authorize_session_close(
        &self,
        identity: &nos_north::tls::Identity,
        owner: &str,
    ) -> Result<(), NorthError> {
        if identity.name == owner {
            return Ok(());
        }
        match &self.nacm_equipements {
            Some(nacm) if nacm.may_close_sessions_of_others(&identity.name) => Ok(()),
            _ => {
                crate::observability::observe_nacm_denial("cli");
                Err(NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Application,
                    label: nos_north::errors::ErrorLabel::AccessDenied,
                    path: None,
                    message: "access denied".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            }
        }
    }

    fn manage_device_deep(
        &self,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::DeviceRequest,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::DeviceResult> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self
                .manage_internal_device_with(&identity, request, Some(true))
                .await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn manage_device(
        &self,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::DeviceRequest,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::DeviceResult> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.manage_internal_device(&identity, request).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn commit_queued(
        &self,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::QueuedCommitRequest,
    ) -> nos_north::tls::FutureCore<'_, u64> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.lsa_commit_queued(&identity, request).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn queue_item_status(
        &self,
        identity: &nos_north::tls::Identity,
        item_id: u64,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::QueueItemStatus> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.lsa_queue_item_status(&identity, item_id).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn queue_item_rollback(
        &self,
        identity: &nos_north::tls::Identity,
        item_id: u64,
    ) -> nos_north::tls::FutureCore<'_, u64> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.lsa_queue_item_rollback(&identity, item_id).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn lsa_devices_action(
        &self,
        identity: &nos_north::tls::Identity,
        action: nos_north::tls::LsaAction,
        devices: Vec<String>,
    ) -> nos_north::tls::FutureCore<'_, Vec<nos_north::tls::LsaDeviceResult>> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self
                .lsa_run_devices_action(&identity, action, devices)
                .await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }
    fn generer_profil(
        &self,
        identity: &nos_north::tls::Identity,
        device: &DeviceId,
        options: &nos_north::tls::OptionsProfilNord,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::DeviceResult> {
        let identity = identity.clone();
        let device = device.clone();
        let options = options.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self
                .generate_profile_internal(&identity, device, options)
                .await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn cli_host_name(&self) -> Option<&str> {
        self.cli_host_name.as_deref()
    }

    fn preview_plan(
        &self,
        identity: &nos_north::tls::Identity,
        plan: &nos_north::tls::NorthPlan,
        format: nos_north::tls::DryRunPreviewFormat,
    ) -> nos_north::tls::FutureCore<'_, Option<Vec<nos_north::tls::DeviceDryRun>>> {
        let identity = identity.clone();
        let plan = plan.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.preview_plan_internal(&identity, &plan, format).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn manage_service(
        &self,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::ServiceRequest,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::DeviceResult> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.manage_internal_service(&identity, request).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn list_alarms(
        &self,
        identity: &nos_north::tls::Identity,
        query: &nos_north::tls::AlarmQuery,
    ) -> nos_north::tls::FutureCore<'_, Vec<nos_north::tls::AlarmView>> {
        let identity = identity.clone();
        let query = query.clone();
        Box::pin(async move { self.list_alarms_internal(&identity, &query) })
    }

    fn open_private_candidate(
        &self,
        identity: &nos_north::tls::Identity,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.open_private_candidate_internal(&identity).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn close_private_candidate(
        &self,
        identity: &nos_north::tls::Identity,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        Box::pin(async move {
            self.close_private_candidate_internal(&identity);
            Ok(())
        })
    }

    fn rebase_private_candidate(
        &self,
        identity: &nos_north::tls::Identity,
    ) -> nos_north::tls::FutureCore<'_, nos_north::tls::RebaseReport> {
        let identity = identity.clone();
        let start = std::time::Instant::now();
        Box::pin(async move {
            let outcome = self.rebase_private_candidate_internal(&identity).await;
            observe_listener_call(&identity, &outcome, start, None);
            outcome
        })
    }

    fn register_exclusive_cli(
        &self,
        identity: &nos_north::tls::Identity,
        active: bool,
    ) -> nos_north::tls::FutureCore<'_, ()> {
        let identity = identity.clone();
        Box::pin(async move {
            self.register_exclusive_cli_internal(&identity, active);
            Ok(())
        })
    }
}

/// Alias of the future returned by the queue executor.
type LowerExecutionFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    nos_txn::commit_queue::TerminatedItem,
                    nos_txn::errors::CommitQueueError,
                >,
            > + Send
            + 'a,
    >,
>;

/// What the executor needs to apply one queue item. The J8 queue stores the encoded plan of each
/// device, but a plan computed at deposit time would be stale when an older item on the same device
/// finishes first. The job therefore keeps the wanted configuration of each device and the executor
/// plans again just before sending. The job is kept in the store (see `lsa_durable`), keyed by the
/// transaction of the item, so that an item found in the queue after a restart can still be run.
struct LowerJob {
    author: String,
    message: String,
    targets: Vec<(DeviceId, DataTree)>,
    /// The configuration of the devices before the item, recorded before each device is changed.
    previous: Vec<(DeviceId, DataTree)>,
    /// Annexes written to the store when every device took the change (service memory and data).
    annexes: Vec<crate::lsa_durable::JobAnnex>,
}

/// What an item changes: the wanted configuration of each device, and the annexes written with it.
#[derive(Default)]
struct LowerPayload {
    targets: Vec<(DeviceId, DataTree)>,
    annexes: Vec<crate::lsa_durable::JobAnnex>,
}

/// State shared between the facade and the scheduler task of the lower queue.
struct LowerShared {
    server: Arc<Server>,
    schema: Arc<YangContext>,
    durable: crate::lsa_durable::LowerStore,
    /// Results of the latest items: a copy of what the store holds, and the only copy if the store
    /// refused the write (the device change is done by then and cannot be undone).
    outcomes: Mutex<BTreeMap<u64, crate::lsa_durable::OutcomeRecord>>,
}

/// The J8 queue of this node with what the `nos-lsa` operations add around it.
struct LowerQueue {
    queue: nos_txn::commit_queue::CommitQueue,
    shared: Arc<LowerShared>,
    /// `(user, label)` to item number: the idempotence of `commit-queued`, kept in the store.
    labels: crate::lsa_durable::DurableLabels,
    /// Serializes deposits so that a label is looked up and recorded atomically.
    deposit_lock: tokio::sync::Mutex<()>,
    _handle: nos_txn::commit_queue::QueueHandle,
}

/// Queue alarms go to the log: the alarm table belongs to the CLI assembly, not to this node core.
struct LowerAlarms;

impl nos_txn::commit_queue::AlarmQueueSignal for LowerAlarms {
    fn raise(
        &self,
        alarm: nos_txn::commit_queue::AlarmQueue,
        element: nos_txn::commit_queue::IdElement,
        device: Option<&DeviceId>,
        _text: &str,
    ) {
        tracing::warn!(?alarm, item = %element, device = ?device.map(DeviceId::as_str), "commit queue alarm");
    }

    fn erase(
        &self,
        alarm: nos_txn::commit_queue::AlarmQueue,
        element: nos_txn::commit_queue::IdElement,
        _device: Option<&DeviceId>,
    ) {
        tracing::debug!(?alarm, item = %element, "commit queue alarm cleared");
    }
}

/// Submission context of the queue: the connector is not used by an asynchronous deposit.
struct LowerContext(NetconfConnector);

impl nos_txn::commit_queue::RepositoryContext<NetconfConnector> for LowerContext {
    fn connector(&self) -> &NetconfConnector {
        &self.0
    }
}

struct LowerExecutor(Arc<LowerShared>);

impl nos_txn::commit_queue::QueueExecutor<NetconfConnector> for LowerExecutor {
    fn execute<'a>(
        &'a self,
        element: &'a nos_txn::commit_queue::ItemQueue,
    ) -> LowerExecutionFuture<'a> {
        Box::pin(async move {
            let item_id = element.id.0;
            let before = operational_commit_queue_item_tree(&self.0.schema, item_id, "executing");
            let result = self.0.run(element).await;
            let status = match &result {
                Ok(item) if item.failed_items.is_empty() => Some("completed"),
                Ok(_) => Some("failed"),
                Err(nos_txn::errors::CommitQueueError::TransientSendFailed { .. }) => {
                    Some("waiting")
                }
                Err(_) => Some("failed"),
            };
            if let (Ok(before), Some(status)) = (before, status)
                && let Ok(after) =
                    operational_commit_queue_item_tree(&self.0.schema, item_id, status)
            {
                self.0.server.publish_operational_changes(
                    &before,
                    &after,
                    format!("commit-queue-{item_id}"),
                );
            }
            result
        })
    }
}

/// A failure text for a result or a log: bounded to 256 bytes, never empty.
fn describe_failure(error: &dyn std::fmt::Display) -> String {
    let mut text = error.to_string().replace(['\n', '\r'], " ");
    if text.len() > 256 {
        let mut cut = 256;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    if text.trim().is_empty() {
        "the device refused the change".to_owned()
    } else {
        text
    }
}

fn lsa_denial(label: nos_north::errors::ErrorLabel, message: &str) -> NorthError {
    NorthError::Protocol {
        error_type: nos_north::errors::ErrorType::Application,
        label,
        path: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn lsa_queue_error(error: nos_txn::errors::CommitQueueError) -> NorthError {
    NorthError::CommitQueue(Box::new(error))
}

impl LowerShared {
    /// Applies one item: the devices one after the other in name order, each in its own transaction
    /// (so a refusing device does not undo a healthy one), then the error policy decides:
    /// `continue` goes on and keeps what was done, `rollback` restores the devices already changed,
    /// `stop` halts the item and locks it. A transient device error is not retried here: it is
    /// reported like any other failure of the device.
    async fn run(
        &self,
        element: &nos_txn::commit_queue::ItemQueue,
    ) -> Result<nos_txn::commit_queue::TerminatedItem, nos_txn::errors::CommitQueueError> {
        use nos_txn::commit_queue::ErrorOption;
        let corrupt = |reason: String| nos_txn::errors::CommitQueueError::CorruptQueue { reason };
        let transaction = element.transaction.value();
        let mut job = self
            .load_job(transaction)
            .await
            .map_err(corrupt)?
            .ok_or_else(|| corrupt("the payload of the item is not in the store".to_owned()))?;
        let mut previous: Vec<(DeviceId, DataTree)> = Vec::new();
        let mut applied = Vec::new();
        let mut failed: Vec<(DeviceId, String)> = Vec::new();
        for (id, wanted) in job.targets.clone() {
            // The state before the item is stored before the device is touched. If the process
            // dies in between, the item is run again after the restart: the device may already
            // carry the change by then, and the stored state is still the one to roll back to.
            let before = match job.previous.iter().find(|(device, _)| *device == id) {
                Some((_, tree)) => Some(tree.clone()),
                None => {
                    let tree = self.current_tree(&id).await;
                    if let Some(tree) = &tree {
                        job.previous.push((id.clone(), tree.clone()));
                        if let Err(reason) = self.save_job(transaction, &job) {
                            tracing::warn!(device = %id, %reason, "the previous configuration could not be stored");
                        }
                    }
                    tree
                }
            };
            match self.apply_one(&id, wanted, &job.message, &job.author).await {
                Ok(()) => {
                    if let Some(tree) = before {
                        previous.push((id.clone(), tree));
                    }
                    applied.push(id);
                }
                Err(LowerApplyError::Transient(reason)) => {
                    return Err(nos_txn::errors::CommitQueueError::TransientSendFailed {
                        device: id,
                        reason,
                    });
                }
                Err(LowerApplyError::Permanent(reason)) => {
                    failed.push((id, reason));
                    if element.option_error != ErrorOption::Continue {
                        break;
                    }
                }
            }
        }
        if !failed.is_empty() && element.option_error == ErrorOption::Rollback {
            for (id, tree) in previous.iter().rev() {
                if self
                    .apply_one(id, tree.clone(), &job.message, &job.author)
                    .await
                    .is_err()
                {
                    tracing::warn!(device = %id, "rollback of a device failed after a queue item error");
                    failed.push((id.clone(), "rollback failed".to_owned()));
                }
            }
            applied.clear();
            previous.clear();
        }
        // What the annexes held before this item: the rollback writes it back. (An item run again
        // after a crash between the annex write and its result records the new values here; its
        // rollback then leaves the annexes as they are.)
        // With `continue`, the devices that accepted the change keep it although another device
        // refused: the memory of the service is written too, or a later delete of the service
        // would not know what to take off those devices (D19).
        let keeps_partial = element.option_error == ErrorOption::Continue && !applied.is_empty();
        let write_annexes = failed.is_empty() || keeps_partial;
        let annexes_previous: Vec<crate::lsa_durable::JobAnnex> =
            if write_annexes && !job.annexes.is_empty() {
                job.annexes
                    .iter()
                    .map(|(key, _)| {
                        let held = self.server.store.read_annex(key).unwrap_or_else(|error| {
                        tracing::warn!(%key, %error, "an annex could not be read before the item");
                        None
                    });
                        (key.clone(), held)
                    })
                    .collect()
            } else {
                Vec::new()
            };
        if write_annexes
            && !job.annexes.is_empty()
            && let Err(reason) = self.write_service_annexes(&job).await
            && let Some((device, _)) = job.targets.first()
        {
            // The devices carry the change but the memory of the service could not be recorded: the
            // item is reported failed, with the reason, and is not rolled back.
            failed.push((
                device.clone(),
                format!("the service memory could not be recorded: {reason}"),
            ));
        }
        let stopped = element.option_error == ErrorOption::Stop && !failed.is_empty();
        let outcome = crate::lsa_durable::OutcomeRecord {
            previous: self.encode_trees(&previous),
            failed: failed
                .iter()
                .map(|(device, reason)| (device.as_str().to_owned(), reason.clone()))
                .collect(),
            annexes_previous,
        };
        // A locked item keeps its job (`retry` runs it again), without the states recorded by this
        // run: they would be stale by the time the operator retries.
        let kept_job = if stopped {
            job.previous.clear();
            self.save_job(transaction, &job).err()
        } else {
            None
        };
        if let Some(reason) = kept_job {
            tracing::warn!(%reason, "the job of a locked item could not be updated");
        }
        self.record_outcome(element.id.0, outcome, (!stopped).then_some(transaction));
        if stopped && let Some((device, reason)) = failed.first().cloned() {
            return Err(nos_txn::errors::CommitQueueError::SendFailed { device, reason });
        }
        Ok(nos_txn::commit_queue::TerminatedItem {
            id: element.id,
            when: now(),
            succeeded_all: applied,
            failed_items: failed,
            services: element.services.clone(),
        })
    }

    /// Encodes configurations for the store. A tree that cannot be encoded is left out (and logged):
    /// the device then has nothing to roll back to, which is what a missing copy already means.
    fn encode_trees(&self, trees: &[(DeviceId, DataTree)]) -> Vec<crate::lsa_durable::DeviceBlob> {
        trees
            .iter()
            .filter_map(
                |(device, tree)| match nos_store::format::encode_tree(tree) {
                    Ok(bytes) => Some((device.as_str().to_owned(), bytes)),
                    Err(error) => {
                        tracing::warn!(%device, %error, "a configuration could not be encoded");
                        None
                    }
                },
            )
            .collect()
    }

    /// Decodes stored configurations against the schema of each device.
    async fn decode_trees(
        &self,
        blobs: &[crate::lsa_durable::DeviceBlob],
    ) -> Result<Vec<(DeviceId, DataTree)>, String> {
        let mut trees = Vec::with_capacity(blobs.len());
        for (name, bytes) in blobs {
            let id = DeviceId::new(name).map_err(|error| error.to_string())?;
            let schema = self
                .server
                .models(&id)
                .await
                .map_err(|error| describe_failure(&error))?;
            let tree = nos_store::format::decode_tree(bytes, &schema)
                .map_err(|error| describe_failure(&error))?;
            trees.push((id, tree));
        }
        Ok(trees)
    }

    /// Writes the annexes of a service item (the memory and the data of its instances) once the
    /// devices have taken the change.
    async fn write_service_annexes(&self, job: &LowerJob) -> Result<(), String> {
        let mut annexes = nos_services::memory::AnnexesService::default();
        for (key, bytes) in &job.annexes {
            match bytes {
                Some(bytes) => annexes.writes.push(nos_services::memory::MemoryAnnex {
                    key: key.clone(),
                    bytes: bytes.clone(),
                }),
                None => annexes.removals.push(key.clone()),
            }
        }
        let options = OptionsTransaction::new_items(&job.author, &job.message);
        self.server
            .write_annex_only(
                nos_txn::tracked::IdTransaction::new(),
                &options,
                &annexes,
                &nos_services::memory::ServiceFreshness::default(),
            )
            .await
            .map_err(|error| describe_failure(&error))?;
        // The next service plan reads the memory again from the store.
        *self
            .server
            .memory_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        Ok(())
    }

    fn save_job(&self, transaction: u64, job: &LowerJob) -> Result<(), String> {
        let encode = |trees: &[(DeviceId, DataTree)]| {
            trees
                .iter()
                .map(|(device, tree)| {
                    nos_store::format::encode_tree(tree)
                        .map(|bytes| (device.as_str().to_owned(), bytes))
                        .map_err(|error| describe_failure(&error))
                })
                .collect::<Result<Vec<_>, _>>()
        };
        self.durable.save_job(
            transaction,
            &crate::lsa_durable::JobRecord {
                author: job.author.clone(),
                message: job.message.clone(),
                targets: encode(&job.targets)?,
                previous: encode(&job.previous)?,
                annexes: job.annexes.clone(),
            },
        )
    }

    /// The stored job of an item, `None` when the store holds none.
    async fn load_job(&self, transaction: u64) -> Result<Option<LowerJob>, String> {
        let Some(record) = self.durable.load_job(transaction)? else {
            return Ok(None);
        };
        Ok(Some(LowerJob {
            author: record.author,
            message: record.message,
            targets: self.decode_trees(&record.targets).await?,
            previous: self.decode_trees(&record.previous).await?,
            annexes: record.annexes,
        }))
    }

    /// Keeps the result of an item (store first, memory always) and drops the job of an item that
    /// ended well, in the same store commit.
    fn record_outcome(
        &self,
        item: u64,
        outcome: crate::lsa_durable::OutcomeRecord,
        job_to_drop: Option<u64>,
    ) {
        if let Err(reason) = self.durable.save_outcome(item, &outcome, job_to_drop) {
            tracing::warn!(item, %reason, "the result of a queue item could not be stored");
        }
        let mut memory = self.outcomes.lock().unwrap_or_else(PoisonError::into_inner);
        memory.insert(item, outcome);
        while memory.len() > crate::lsa_durable::OUTCOMES_MAX {
            memory.pop_first();
        }
    }

    /// The result of a finished item: from memory, else from the store (items of an earlier run).
    fn outcome(&self, item: u64) -> Result<Option<crate::lsa_durable::OutcomeRecord>, String> {
        if let Some(found) = self
            .outcomes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&item)
        {
            return Ok(Some(found.clone()));
        }
        self.durable.load_outcome(item)
    }

    /// The kept copy of a device, read before an item changes it.
    async fn current_tree(&self, id: &DeviceId) -> Option<DataTree> {
        let schema = self.server.models(id).await.ok()?;
        self.server
            .store
            .read_config(id, &schema)
            .ok()
            .flatten()
            .map(|config| config.tree)
    }

    /// Plans and applies the wanted configuration of one device; the commit author is the caller.
    async fn apply_one(
        &self,
        id: &DeviceId,
        wanted: DataTree,
        message: &str,
        author: &str,
    ) -> Result<(), LowerApplyError> {
        let plan = self
            .server
            .schedule_transaction(
                vec![(id.clone(), ModificationTarget::Wanted(wanted))],
                None,
                None,
            )
            .await
            .map_err(|e| LowerApplyError::Permanent(describe_failure(&e)))?;
        match self
            .server
            .apply_transaction(&plan, Some(plan.fingerprint), message, author)
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if transient_queue_error(&error) => {
                Err(LowerApplyError::Transient(describe_failure(&error)))
            }
            Err(error) => Err(LowerApplyError::Permanent(describe_failure(&error))),
        }
    }
}

enum LowerApplyError {
    Transient(String),
    Permanent(String),
}

fn transient_queue_error(error: &NorthError) -> bool {
    matches!(
        error,
        NorthError::Transaction(cause)
            if matches!(cause.as_ref(), nos_txn::errors::TxnError::DeviceFailure { source, .. }
                if matches!(source.cause(),
                    nos_connect::errors::ConnectionError::Network { .. }
                        | nos_connect::errors::ConnectionError::Ssh { .. }
                        | nos_connect::errors::ConnectionError::TimeoutExceeded { .. }
                        | nos_connect::errors::ConnectionError::ClosedSession
                        | nos_connect::errors::ConnectionError::InvalidFrame { .. }))
    )
}

/// What a queue found at open was and what was done with it, for the log.
#[derive(Debug, Default)]
struct LowerReconciliation {
    /// Items interrupted while executing, run again.
    resumed: usize,
    /// Items interrupted after their result was stored: only the queue bookkeeping was missing.
    already_done: usize,
    /// Items interrupted whose job is not in the store: left locked, with the reason in the queue.
    signalled: usize,
    /// Jobs of items that no longer exist, removed.
    orphan_jobs: usize,
}

impl ServerCore {
    /// The queue of the `nos-lsa` operations, opened and started on first use (the scheduler task
    /// needs a running runtime, which `ServerCore::new` may not have).
    /// Opens the queue of the `nos-lsa` operations now, so that the items a previous run left in it
    /// (waiting, or interrupted while executing) run without waiting for a first call. A server that
    /// is part of a cluster does not call this: only the leader may run the queue.
    ///
    /// # Errors
    ///
    /// The queue cannot be opened or reconciled.
    pub async fn start_lower_queue(&self) -> Result<(), NorthError> {
        self.lower_queue().await.map(|_| ())
    }

    async fn lower_queue(&self) -> Result<Arc<LowerQueue>, NorthError> {
        self.lower_queue
            .get_or_try_init(|| self.open_lower_queue())
            .await
            .map(Arc::clone)
    }

    async fn open_lower_queue(&self) -> Result<Arc<LowerQueue>, NorthError> {
        let shared = Arc::new(LowerShared {
            server: Arc::clone(&self.server),
            schema: Arc::clone(&self.schema_server),
            durable: crate::lsa_durable::LowerStore::new(Arc::clone(&self.server.store)),
            outcomes: Mutex::new(BTreeMap::new()),
        });
        let queue = nos_txn::commit_queue::CommitQueue::open(
            Arc::clone(&self.server.store),
            self.queue_settings
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            Arc::new(LowerAlarms),
        )
        .map_err(lsa_queue_error)?;
        // Before the scheduler starts: what the previous run left must be settled first, or the
        // scheduler would pick up an item that is still marked as executing.
        let report = self.reconcile_lower_queue(&queue, &shared).await?;
        if report.resumed + report.already_done + report.signalled + report.orphan_jobs > 0 {
            tracing::info!(?report, "lower commit queue reconciled after a restart");
        }
        let handle = queue
            .start::<NetconfConnector>(Arc::new(LowerExecutor(Arc::clone(&shared))))
            .map_err(lsa_queue_error)?;
        Ok(Arc::new(LowerQueue {
            queue,
            shared,
            labels: crate::lsa_durable::DurableLabels::new(
                Arc::clone(&self.server.store),
                crate::lsa_durable::LOWER_SPACE,
            ),
            deposit_lock: tokio::sync::Mutex::new(()),
            _handle: handle,
        }))
    }

    /// Items that were waiting at the restart run as usual (their job is in the store). An item that
    /// was executing is not left locked: the executor plans again from the wanted configuration, so
    /// running it a second time is safe, and the configuration it started from was stored before it
    /// touched each device, so its rollback stays right. If the result of such an item is already in
    /// the store, only the queue lost track of it and the item is dropped. An item without a stored
    /// job cannot run: the queue keeps it locked with its reason, and it is counted as signalled.
    async fn reconcile_lower_queue(
        &self,
        queue: &nos_txn::commit_queue::CommitQueue,
        shared: &Arc<LowerShared>,
    ) -> Result<LowerReconciliation, NorthError> {
        use nos_txn::commit_queue::{ItemState, QueueFilter};
        let mut report = LowerReconciliation::default();
        let before = queue
            .list_entries(QueueFilter::default())
            .map_err(lsa_queue_error)?;
        let interrupted = before
            .iter()
            .filter(|item| matches!(item.state, ItemState::InProgress))
            .map(|item| item.id)
            .collect::<Vec<_>>();
        queue
            .resume::<NetconfConnector>(&LowerExecutor(Arc::clone(shared)))
            .await
            .map_err(lsa_queue_error)?;
        let mut live_jobs = BTreeSet::new();
        for item in &before {
            let Some(element) = queue.detail(item.id).map_err(lsa_queue_error)? else {
                continue;
            };
            let transaction = element.transaction.value();
            live_jobs.insert(transaction);
            if !interrupted.contains(&item.id) {
                continue;
            }
            let finished = shared.outcome(item.id.0).ok().flatten().is_some();
            let has_job = matches!(shared.durable.load_job(transaction), Ok(Some(_)));
            if finished {
                queue.delete(item.id).map_err(lsa_queue_error)?;
                report.already_done += 1;
            } else if has_job {
                queue.retry(item.id).map_err(lsa_queue_error)?;
                report.resumed += 1;
            } else {
                report.signalled += 1;
            }
        }
        for transaction in shared.durable.job_transactions().unwrap_or_default() {
            if !live_jobs.contains(&transaction) && shared.durable.delete_job(transaction).is_ok() {
                report.orphan_jobs += 1;
            }
        }
        Ok(report)
    }

    /// NACM call point of the `nos-lsa` operations (the whole node, no device path).
    fn authorize_lsa(
        &self,
        identity: &nos_north::tls::Identity,
        action: nos_north::tls::AccessAction,
    ) -> Result<(), NorthError> {
        let target = nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        nos_north::tls::Core::authorize(self, identity, action, &target)
    }

    /// Enqueues the wanted configurations and returns the number of the new item. Nothing is
    /// written outside the queue: the devices change only when the executor reaches the item.
    async fn lsa_deposit(
        &self,
        lower: &LowerQueue,
        author: &str,
        message: String,
        mode: nos_txn::commit_queue::Mode,
        option_error: nos_txn::commit_queue::ErrorOption,
        payload: LowerPayload,
    ) -> Result<u64, NorthError> {
        let LowerPayload { targets, annexes } = payload;
        let plan = self
            .server
            .schedule_transaction(
                targets
                    .into_iter()
                    .map(|(id, tree)| (id, ModificationTarget::Wanted(tree)))
                    .collect(),
                None,
                None,
            )
            .await?;
        // The plan only gives the queue its devices and an identifier; the executor plans again.
        self.server
            .transactions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&plan.id);
        let plan_id = plan.id;
        let job = LowerJob {
            author: author.to_owned(),
            message,
            targets: plan
                .devices
                .iter()
                .filter(|device| !device.plan.is_empty())
                .map(|device| (device.sequence.device.clone(), device.plan.desired.clone()))
                .collect(),
            previous: Vec::new(),
            annexes,
        };
        // The job is in the store before the deposit: the scheduler may pick the item at once, and
        // an item found in the queue after a restart must find its job there.
        lower
            .shared
            .save_job(plan_id.value(), &job)
            .map_err(|reason| {
                lsa_denial(nos_north::errors::ErrorLabel::OperationFailed, &reason)
            })?;
        let options = nos_txn::commit_queue::QueueOptions {
            send: nos_txn::commit_queue::Dispatch::Asynchronous,
            mode: Some(mode),
            option_error: Some(option_error),
            lock: false,
            block_the_others: false,
            synchronous_timeout: None,
            services: Vec::new(),
        };
        let context = LowerContext(NetconfConnector::new());
        match lower.queue.deposit(&context, plan, options).await {
            Ok(nos_txn::commit_queue::Deposition::Identifier(id)) => Ok(id.0),
            Ok(nos_txn::commit_queue::Deposition::Finished(item)) => Ok(item.id.0),
            Err(error) => {
                if let Err(reason) = lower.shared.durable.delete_job(plan_id.value()) {
                    tracing::warn!(%reason, "the job of a refused deposit could not be removed");
                }
                Err(lsa_queue_error(error))
            }
        }
    }

    /// `commit-queued` on a top node: the candidate holds lower nodes mounted as devices; each one
    /// gets its plan, and the plans go to the two-stage queue, which sends them to the lower
    /// nodes. The commit author of the caller travels with the deposit. Nothing is written to a
    /// lower node here: the queue does it, and writes the top store when the lower nodes answered.
    async fn lsa_top_commit_queued(
        &self,
        top: &Arc<crate::lsa_wiring::TopWiring>,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::QueuedCommitRequest,
    ) -> Result<u64, NorthError> {
        use nos_txn::lsa_queue::{LowerNodePayload, LowerNodePlan, LsaDepositResult, LsaOptions};
        let _cycle = self.candidate_cycle.lock().await;
        self.verify_candidate_lock(identity)?;
        let mut candidates = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, state)| (id.clone(), state.clone()))
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let service_wanted = self
            .service_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let server_config = self
            .server_config_candidate_write_with_services(service_wanted.as_ref())
            .await?;
        if let Some(wanted) = service_wanted {
            // The candidate holds service data: plan the service together with any device and
            // server configuration candidate edits, and queue the combined plan.
            if let Some((id, _)) = candidates
                .iter()
                .find(|(id, _)| top.lower_node_of(id).is_none())
            {
                return Err(lsa_denial(
                    nos_north::errors::ErrorLabel::OperationFailed,
                    &format!("device {id} is not a lower node of the placement map"),
                ));
            }
            let candidate_targets: Vec<(DeviceId, DataTree)> = candidates
                .iter()
                .map(|(id, state)| (id.clone(), state.tree.clone()))
                .collect();
            let id = self
                .lsa_top_service_queued(
                    top,
                    identity,
                    &request,
                    &wanted,
                    server_config.as_deref(),
                    &candidate_targets,
                )
                .await?;
            // The candidate is consumed by the deposit, as by a direct commit.
            self.clear_service_candidate();
            if !candidates.is_empty() {
                let mut stored = self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for (id, _) in &candidates {
                    stored.remove(id);
                }
            }
            if server_config.is_some() {
                *self
                    .server_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                *self
                    .server
                    .server_candidate_data
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
            }
            self.invalidate_candidate_plans();
            return Ok(id);
        }
        if candidates.is_empty() {
            return Err(lsa_denial(
                nos_north::errors::ErrorLabel::OperationFailed,
                "candidate holds no device configuration",
            ));
        }
        if let Some((id, _)) = candidates
            .iter()
            .find(|(id, _)| top.lower_node_of(id).is_none())
        {
            return Err(lsa_denial(
                nos_north::errors::ErrorLabel::OperationFailed,
                &format!("device {id} is not a lower node of the placement map"),
            ));
        }
        let transaction = self
            .server
            .schedule_transaction(
                candidates
                    .iter()
                    .map(|(id, state)| (id.clone(), ModificationTarget::Wanted(state.tree.clone())))
                    .collect(),
                None,
                None,
            )
            .await?;
        // As for the lower queue: the plan only gives the deposit its devices; the lower nodes
        // apply the payload themselves, so the local transaction must not stay pending.
        self.server
            .transactions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&transaction.id);
        let mut nodes = BTreeMap::new();
        for device in transaction
            .devices
            .iter()
            .filter(|device| !device.plan.is_empty())
        {
            let Some(entry) = top.lower_node_of(&device.sequence.device) else {
                continue;
            };
            let payload_xml = String::from_utf8(device.plan.load.clone()).map_err(|_| {
                lsa_denial(
                    nos_north::errors::ErrorLabel::OperationFailed,
                    "the payload of a lower node is not UTF-8",
                )
            })?;
            nodes.insert(
                entry.id,
                LowerNodePayload {
                    base: Some(device.plan.version_base),
                    // The accepted change is recorded in the top store as the exact payload sent.
                    encoded_diff: device.plan.load.clone(),
                    payload_xml,
                    plan_fingerprint: device.plan.fingerprint,
                },
            );
        }
        let mut message = "commit-queued".to_owned();
        if let Some(label) = request.label.as_deref().filter(|label| !label.is_empty()) {
            message.push_str(&format!(" label {label}"));
        }
        let options = LsaOptions {
            send: nos_txn::commit_queue::Dispatch::Asynchronous,
            mode: Some(if request.atomic {
                nos_txn::commit_queue::Mode::Atomic
            } else {
                nos_txn::commit_queue::Mode::NotAtomic
            }),
            error_option: Some(queue_error_option(request.error_option)),
            sync_timeout: None,
            author: identity.name.clone(),
            message,
            comment: request.comment.clone().unwrap_or_default(),
            services: Vec::new(),
        };
        let plan = LowerNodePlan {
            transaction: transaction.id,
            nodes,
        };
        let id = match top.deposit(plan, options).await {
            Ok(LsaDepositResult::AsyncSubmitted { id, .. }) => id.0,
            Ok(LsaDepositResult::Completed(element)) => element.id.0,
            Err(error) => {
                return Err(lsa_denial(
                    nos_north::errors::ErrorLabel::OperationFailed,
                    &describe_failure(&error),
                ));
            }
        };
        // The candidate is consumed by the deposit, as by a direct commit.
        {
            let mut stored = self
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (id, _) in &candidates {
                stored.remove(id);
            }
        }
        self.invalidate_candidate_plans();
        Ok(id)
    }

    async fn lsa_commit_queued(
        &self,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::QueuedCommitRequest,
    ) -> Result<u64, NorthError> {
        self.authorize_lsa(identity, nos_north::tls::AccessAction::Write)?;
        self.keep_cluster_write()?;
        let label = request.label.clone().filter(|label| !label.is_empty());
        let label_error =
            |reason: String| lsa_denial(nos_north::errors::ErrorLabel::OperationFailed, &reason);
        if let Some(top) = self.server.lsa_top() {
            // Same idempotence as a lower node: the label of a user names one item, and the table
            // is in the store so that a retry after a restart finds it.
            let _serial = self.top_deposit_lock.lock().await;
            if let Some(label) = &label
                && let Some(item) = self
                    .top_labels
                    .lookup(&identity.name, label)
                    .map_err(label_error)?
            {
                return Ok(item);
            }
            let item = self.lsa_top_commit_queued(&top, identity, request).await?;
            if let Some(label) = &label
                && let Err(reason) = self.top_labels.remember(&identity.name, label, item)
            {
                tracing::warn!(item, %reason, "the label of a queue item could not be stored");
            }
            return Ok(item);
        }
        let lower = self.lower_queue().await?;
        let _serial = lower.deposit_lock.lock().await;
        if let Some(label) = &label
            && let Some(item) = lower
                .labels
                .lookup(&identity.name, label)
                .map_err(label_error)?
        {
            return Ok(item);
        }
        let _cycle = self.candidate_cycle.lock().await;
        self.verify_candidate_lock(identity)?;
        let mut candidates = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, state)| (id.clone(), state.clone()))
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let service_wanted = self
            .service_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let server_config = self
            .server_config_candidate_write_with_services(service_wanted.as_ref())
            .await?;
        let payload = if let Some(wanted) = &service_wanted {
            // The candidate holds service data: the service is planned now together with any
            // direct device and server configuration edits, and all resulting targets/annexes
            // are queued as one item.
            let candidate_targets: Vec<(DeviceId, DataTree)> = candidates
                .iter()
                .map(|(id, state)| (id.clone(), state.tree.clone()))
                .collect();
            self.lsa_service_targets(wanted, server_config.as_deref(), &candidate_targets)
                .await?
        } else {
            if candidates.is_empty() {
                return Err(lsa_denial(
                    nos_north::errors::ErrorLabel::OperationFailed,
                    "candidate holds no device configuration",
                ));
            }
            let mut annexes = Vec::new();
            if let Some(bytes) = &server_config {
                annexes.push((SERVER_CONFIG_ANNEX_KEY.to_owned(), Some(bytes.clone())));
            }
            LowerPayload {
                targets: candidates
                    .iter()
                    .map(|(id, state)| (id.clone(), state.tree.clone()))
                    .collect(),
                annexes,
            }
        };
        // No freshness check against running: the item is planned again when it is executed, and an
        // older queued item may still be waiting to change the same devices (the candidate is then
        // legitimately older than running). The last queued candidate wins, as in a commit queue.
        let mut message = "commit-queued".to_owned();
        if let Some(comment) = &request.comment {
            message.push_str(&format!(" comment {comment}"));
        }
        if let Some(label) = &label {
            message.push_str(&format!(" label {label}"));
        }
        let mode = if request.atomic {
            nos_txn::commit_queue::Mode::Atomic
        } else {
            nos_txn::commit_queue::Mode::NotAtomic
        };
        let item = self
            .lsa_deposit(
                &lower,
                &identity.name,
                message,
                mode,
                queue_error_option(request.error_option),
                payload,
            )
            .await?;
        // The candidate is consumed by the deposit, as by a direct commit.
        {
            let mut stored = self
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (id, _) in &candidates {
                stored.remove(id);
            }
        }
        if service_wanted.is_some() {
            self.clear_service_candidate();
        }
        if server_config.is_some() {
            *self
                .server_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
            *self
                .server
                .server_candidate_data
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
        }
        self.invalidate_candidate_plans();
        if let Some(label) = label
            && let Err(reason) = lower.labels.remember(&identity.name, &label, item)
        {
            tracing::warn!(item, %reason, "the label of a queue item could not be stored");
        }
        Ok(item)
    }

    async fn lsa_queue_item_status(
        &self,
        identity: &nos_north::tls::Identity,
        item_id: u64,
    ) -> Result<nos_north::tls::QueueItemStatus, NorthError> {
        use nos_north::tls::{LsaFailedDevice, QueueItemState, QueueItemStatus};
        use nos_txn::commit_queue::{IdElement, ItemState};
        self.authorize_lsa(identity, nos_north::tls::AccessAction::Read)?;
        if let Some(top) = self.server.lsa_top() {
            return lsa_top_item_status(&top, item_id);
        }
        let lower = self.lower_queue().await?;
        let id = IdElement(item_id);
        let outcome_of = |item: u64| {
            lower.shared.outcome(item).map_err(|reason| {
                lsa_denial(nos_north::errors::ErrorLabel::OperationFailed, &reason)
            })
        };
        let failed_of = |failed: &[(String, String)]| {
            failed
                .iter()
                .map(|(device, reason)| LsaFailedDevice {
                    name: device.clone(),
                    reason: reason.clone(),
                })
                .collect::<Vec<_>>()
        };
        let status = |state, waiting_for, failed_devices| QueueItemStatus {
            state,
            waiting_for,
            failed_devices,
        };
        match lower.queue.state(id) {
            Some(ItemState::Waiting { wait }) => {
                // The stored list is the one of the deposit: keep the items still in the queue.
                let waiting_for = wait
                    .iter()
                    .filter(|older| lower.queue.state(**older).is_some())
                    .map(|older| older.0)
                    .collect::<Vec<_>>();
                let state = if waiting_for.is_empty() {
                    QueueItemState::Executing
                } else {
                    QueueItemState::Waiting
                };
                Ok(status(state, waiting_for, Vec::new()))
            }
            Some(ItemState::InProgress) => {
                Ok(status(QueueItemState::Executing, Vec::new(), Vec::new()))
            }
            Some(ItemState::Locked { .. }) => {
                let failed = outcome_of(item_id)?
                    .map(|outcome| failed_of(&outcome.failed))
                    .unwrap_or_default();
                Ok(status(QueueItemState::Locked, Vec::new(), failed))
            }
            // Not in the queue any more: the result kept by the executor answers, also for an item
            // that an earlier run of the process executed.
            None => match outcome_of(item_id)? {
                Some(outcome) => {
                    let state = if outcome.failed.is_empty() {
                        QueueItemState::Completed
                    } else {
                        QueueItemState::Failed
                    };
                    Ok(status(state, Vec::new(), failed_of(&outcome.failed)))
                }
                None => Err(lsa_denial(
                    nos_north::errors::ErrorLabel::DataMissing,
                    "unknown queue item",
                )),
            },
        }
    }

    async fn lsa_queue_item_rollback(
        &self,
        identity: &nos_north::tls::Identity,
        item_id: u64,
    ) -> Result<u64, NorthError> {
        use nos_txn::commit_queue::IdElement;
        self.authorize_lsa(identity, nos_north::tls::AccessAction::Write)?;
        self.keep_cluster_write()?;
        if let Some(top) = self.server.lsa_top() {
            return lsa_top_item_rollback(&top, item_id).await;
        }
        let lower = self.lower_queue().await?;
        let _serial = lower.deposit_lock.lock().await;
        let id = IdElement(item_id);
        let unknown = || {
            lsa_denial(
                nos_north::errors::ErrorLabel::DataMissing,
                "unknown queue item",
            )
        };
        let not_completed = || {
            lsa_denial(
                nos_north::errors::ErrorLabel::OperationFailed,
                "the queue item is not completed",
            )
        };
        if lower.queue.state(id).is_some() {
            return Err(not_completed());
        }
        // The result of the item is in the store, so an item executed before a restart can still be
        // rolled back: its previous configurations are there too.
        let outcome = lower
            .shared
            .outcome(item_id)
            .map_err(|reason| lsa_denial(nos_north::errors::ErrorLabel::OperationFailed, &reason))?
            .ok_or_else(unknown)?;
        if !outcome.failed.is_empty() {
            return Err(not_completed());
        }
        let previous = lower
            .shared
            .decode_trees(&outcome.previous)
            .await
            .map_err(|reason| {
                lsa_denial(nos_north::errors::ErrorLabel::OperationFailed, &reason)
            })?;
        self.lsa_deposit(
            &lower,
            &identity.name,
            format!("queue-item-rollback {item_id}"),
            nos_txn::commit_queue::Mode::Atomic,
            nos_txn::commit_queue::ErrorOption::Rollback,
            LowerPayload {
                targets: previous,
                // The service instances the item wrote go away with the device changes.
                annexes: outcome.annexes_previous,
            },
        )
        .await
    }

    async fn lsa_run_devices_action(
        &self,
        identity: &nos_north::tls::Identity,
        action: nos_north::tls::LsaAction,
        devices: Vec<String>,
    ) -> Result<Vec<nos_north::tls::LsaDeviceResult>, NorthError> {
        use nos_devices::drifts::SyncState;
        use nos_north::tls::{LsaAction, LsaDeviceResult, LsaDeviceStatus};
        if let Some(nacm) = &self.nacm_equipements {
            nacm.authorize_rpc(identity, "nos-lsa", "lsa-devices-action", false)
                .inspect_err(|_| self.observe_nacm_listener(identity))?;
        }
        self.authorize_lsa(identity, nos_north::tls::AccessAction::Execution)?;
        if action == LsaAction::SyncFrom {
            self.keep_cluster_write()?;
        }
        if let Some(top) = self.server.lsa_top()
            && top.role() == crate::config::LsaRole::Middle
        {
            let lower_action = match action {
                LsaAction::SyncFrom => nos_devices::lsa_sync::LowerDeviceActionKind::SyncFrom,
                LsaAction::CheckSync => nos_devices::lsa_sync::LowerDeviceActionKind::CheckSync,
                LsaAction::CompareConfig => {
                    nos_devices::lsa_sync::LowerDeviceActionKind::CompareConfig
                }
            };
            let forwarded = top.forward_devices_action(lower_action, &devices).await;
            return Ok(forwarded
                .into_iter()
                .map(|r| {
                    let status = match r.status {
                        nos_devices::lsa_sync::LowerSyncStatus::InSync => LsaDeviceStatus::InSync,
                        nos_devices::lsa_sync::LowerSyncStatus::OutOfSync => {
                            LsaDeviceStatus::OutOfSync
                        }
                        nos_devices::lsa_sync::LowerSyncStatus::Locked => LsaDeviceStatus::Locked,
                        nos_devices::lsa_sync::LowerSyncStatus::Unknown => LsaDeviceStatus::Error,
                    };
                    LsaDeviceResult {
                        device: r.device,
                        status,
                        diff: r.diff_text,
                        reason: r.reason,
                    }
                })
                .collect());
        }
        let names = if devices.is_empty() {
            let all = self.server.list_devices().await?;
            if all.is_empty() {
                self.authorize_lsa(identity, action.access())?;
                Vec::new()
            } else {
                let allowed: Vec<String> = all
                    .iter()
                    .filter(|device| {
                        self.authorize_lsa_device_target(identity, &device.id, action)
                            .is_ok()
                    })
                    .map(|device| device.id.as_str().to_owned())
                    .collect();
                if allowed.is_empty() {
                    return Err(NorthError::Protocol {
                        error_type: nos_north::errors::ErrorType::Application,
                        label: nos_north::errors::ErrorLabel::AccessDenied,
                        path: None,
                        message: "access denied".to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    });
                }
                allowed
            }
        } else {
            let mut seen = BTreeSet::new();
            let dedup: Vec<String> = devices
                .into_iter()
                .filter(|name| seen.insert(name.clone()))
                .collect();
            for name in &dedup {
                if let Ok(id) = DeviceId::new(name) {
                    self.authorize_lsa_device_target(identity, &id, action)?;
                } else {
                    self.authorize_lsa(identity, action.access())?;
                }
            }
            dedup
        };
        let result = |device: String, status, diff, reason| LsaDeviceResult {
            device,
            status,
            diff,
            reason,
        };
        let mut results = Vec::with_capacity(names.len());
        for name in names {
            let Ok(id) = DeviceId::new(&name) else {
                results.push(result(
                    name,
                    LsaDeviceStatus::Error,
                    None,
                    Some("invalid device name".to_owned()),
                ));
                continue;
            };
            let entry = match action {
                LsaAction::SyncFrom => {
                    match self.server.sync_from_internal(&id, &identity.name).await {
                        Ok(_) => result(name, LsaDeviceStatus::Ok, None, None),
                        Err(error) => result(
                            name,
                            LsaDeviceStatus::Error,
                            None,
                            Some(describe_failure(&error)),
                        ),
                    }
                }
                LsaAction::CheckSync | LsaAction::CompareConfig => {
                    match self.server.verify_internal_drifts(&id).await {
                        Ok(report) => match report.state {
                            SyncState::InPhase => result(name, LsaDeviceStatus::InSync, None, None),
                            SyncState::Drift => {
                                let diff = if action == LsaAction::CompareConfig {
                                    Some(self.sanitized_drift_text(identity, &id, &report).await?)
                                } else {
                                    None
                                };
                                result(name, LsaDeviceStatus::OutOfSync, diff, None)
                            }
                            SyncState::NeverSynced => result(
                                name,
                                LsaDeviceStatus::Unknown,
                                None,
                                Some("the device was never synchronized".to_owned()),
                            ),
                        },
                        Err(error) => result(
                            name,
                            LsaDeviceStatus::Unknown,
                            None,
                            Some(describe_failure(&error)),
                        ),
                    }
                }
            };
            results.push(entry);
        }
        Ok(results)
    }
}

/// Status of an element of the two-stage queue of a top node, from its state (active elements) or
/// from the record of the completed ones.
fn lsa_top_item_status(
    top: &crate::lsa_wiring::TopWiring,
    item_id: u64,
) -> Result<nos_north::tls::QueueItemStatus, NorthError> {
    use nos_north::tls::{LsaFailedDevice, QueueItemState, QueueItemStatus};
    use nos_txn::lsa_queue::{LowerNodeFailure, LsaState};
    let id = nos_txn::commit_queue::IdElement(item_id);
    let failed_of = |failures: Vec<&LowerNodeFailure>| {
        failures
            .into_iter()
            .map(|failure| LsaFailedDevice {
                name: failure
                    .device
                    .clone()
                    .unwrap_or_else(|| failure.lower_node.as_str().to_owned()),
                reason: failure.reason.clone(),
            })
            .collect::<Vec<_>>()
    };
    let status = |state, waiting_for, failed_devices| QueueItemStatus {
        state,
        waiting_for,
        failed_devices,
    };
    // A finished element is answered from the record of finished elements below: the queue says
    // `Completed` for any of them, also when a lower node failed.
    if let Some(state) = top
        .queue()
        .state(id)
        .filter(|state| *state != LsaState::Completed)
    {
        let element = top.queue().detail(id).map_err(|error| {
            lsa_denial(
                nos_north::errors::ErrorLabel::OperationFailed,
                &describe_failure(&error),
            )
        })?;
        let failures = element
            .iter()
            .flat_map(|element| element.nodes.values())
            .filter_map(|change| change.failure.as_ref())
            .collect::<Vec<_>>();
        return Ok(match state {
            LsaState::Waiting { waiting_for } => status(
                QueueItemState::Waiting,
                waiting_for.iter().map(|older| older.0).collect(),
                Vec::new(),
            ),
            LsaState::Submitting | LsaState::WaitingLower { .. } => {
                status(QueueItemState::Executing, Vec::new(), Vec::new())
            }
            LsaState::Completed => status(QueueItemState::Completed, Vec::new(), Vec::new()),
            LsaState::Failed { .. } => {
                status(QueueItemState::Failed, Vec::new(), failed_of(failures))
            }
            LsaState::Locked { .. } => {
                status(QueueItemState::Locked, Vec::new(), failed_of(failures))
            }
        });
    }
    let finished = top.queue().completed(usize::MAX).map_err(|error| {
        lsa_denial(
            nos_north::errors::ErrorLabel::OperationFailed,
            &describe_failure(&error),
        )
    })?;
    match finished.iter().find(|element| element.id == id) {
        // The element that records a rollback: it fails when a lower node could not roll back.
        Some(element) if !element.rollback_failed.is_empty() => Ok(status(
            QueueItemState::Failed,
            Vec::new(),
            failed_of(element.rollback_failed.iter().collect()),
        )),
        Some(element) if element.failed.is_empty() => {
            Ok(status(QueueItemState::Completed, Vec::new(), Vec::new()))
        }
        Some(element) => Ok(status(
            QueueItemState::Failed,
            Vec::new(),
            failed_of(element.failed.values().collect()),
        )),
        None => Err(lsa_denial(
            nos_north::errors::ErrorLabel::DataMissing,
            "unknown queue item",
        )),
    }
}

/// `queue-item-rollback` on a top node: the top node asks each lower node that finished the item to
/// roll back its own item (the `nos-lsa` operation of the lower node), records a new element for the
/// whole and returns its number. If some lower nodes cannot roll back, the error names each one with
/// its reason, so the caller gets one aggregated answer; the new element is kept either way and shows
/// the failed nodes in its status.
async fn lsa_top_item_rollback(
    top: &crate::lsa_wiring::TopWiring,
    item_id: u64,
) -> Result<u64, NorthError> {
    use nos_txn::lsa_queue::LsaError;
    let failed =
        |message: &str| lsa_denial(nos_north::errors::ErrorLabel::OperationFailed, message);
    match top
        .rollback(nos_txn::commit_queue::IdElement(item_id))
        .await
    {
        Ok(new) => Ok(new.0),
        Err(LsaError::UnknownElement { .. }) => Err(lsa_denial(
            nos_north::errors::ErrorLabel::DataMissing,
            "unknown queue item",
        )),
        Err(LsaError::ElementInProgress { .. }) => Err(failed("the queue item is not completed")),
        Err(LsaError::RollbackFailed { failures, .. }) => {
            let nodes = failures
                .iter()
                .map(|failure| {
                    let device = failure
                        .device
                        .as_deref()
                        .map(|device| format!("/{device}"))
                        .unwrap_or_default();
                    format!("{}{device}: {}", failure.lower_node, failure.reason)
                })
                .collect::<Vec<_>>()
                .join("; ");
            Err(failed(&describe_failure(&format!(
                "rollback failed on {} lower node(s): {nodes}",
                failures.len()
            ))))
        }
        Err(error) => Err(failed(&describe_failure(&error))),
    }
}

fn queue_error_option(
    option: nos_north::tls::LsaErrorOption,
) -> nos_txn::commit_queue::ErrorOption {
    match option {
        nos_north::tls::LsaErrorOption::Continue => nos_txn::commit_queue::ErrorOption::Continue,
        nos_north::tls::LsaErrorOption::Rollback => nos_txn::commit_queue::ErrorOption::Rollback,
        nos_north::tls::LsaErrorOption::Stop => nos_txn::commit_queue::ErrorOption::Stop,
    }
}

/// Host key fingerprint set when a device is created by the
/// CLI: well-formed, but it matches no key. The connection
/// is refused until `ssh fetch-host-keys` has recorded the real fingerprint.
const FINGERPRINT_TO_RECOVER: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn device_cli_error(message: String) -> NorthError {
    NorthError::Protocol {
        error_type: nos_north::errors::ErrorType::Application,
        label: nos_north::errors::ErrorLabel::MissingElement,
        path: None,
        message,
        app_tag: None,
        info: Vec::new(),
    }
}

/// The server, with the CLI user as commit author (instead of `USER`).
struct AuthorEngine<'a> {
    core: &'a ServerCore,
    server: &'a Server,
    identity: &'a nos_north::tls::Identity,
    author: String,
    sanitize_compare: bool,
}

impl Engine for AuthorEngine<'_> {
    fn author_by_default(&self) -> String {
        self.author.clone()
    }

    fn list_devices(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<Device>, NorthError>> + Send {
        Engine::list_devices(self.server)
    }

    fn add_device(
        &self,
        device: Device,
        author: &str,
    ) -> impl std::future::Future<Output = Result<CommitNumber, NorthError>> + Send {
        Engine::add_device(self.server, device, author)
    }

    fn remove_device(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl std::future::Future<Output = Result<CommitNumber, NorthError>> + Send {
        Engine::remove_device(self.server, id, author)
    }

    fn load_models(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl std::future::Future<Output = Result<Arc<YangContext>, NorthError>> + Send {
        Engine::load_models(self.server, id, author)
    }

    fn models(
        &self,
        id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<Arc<YangContext>, NorthError>> + Send {
        Engine::models(self.server, id)
    }

    fn sync_from(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl std::future::Future<Output = Result<SyncReport, NorthError>> + Send {
        Engine::sync_from(self.server, id, author)
    }

    fn close_transactions(
        &self,
        id: &DeviceId,
        author: &str,
        reason: &str,
    ) -> impl std::future::Future<Output = Result<Vec<CommitNumber>, NorthError>> + Send {
        Engine::close_transactions(self.server, id, author, reason)
    }

    fn transactions_to_resolve(
        &self,
        id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<Vec<UnfinishedTransaction>, NorthError>> + Send
    {
        Engine::transactions_to_resolve(self.server, id)
    }

    fn verify_drifts(
        &self,
        id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<DriftReport, NorthError>> + Send {
        let id = id.clone();
        async move {
            let report = Engine::verify_drifts(self.server, &id).await?;
            if self.sanitize_compare {
                self.core
                    .sanitized_drift_report(self.identity, &id, report)
                    .await
            } else {
                Ok(report)
            }
        }
    }

    fn drift_detail(
        &self,
        id: &DeviceId,
    ) -> impl std::future::Future<Output = Option<String>> + Send {
        Engine::drift_detail(self.server, id)
    }

    fn read_config(
        &self,
        id: &DeviceId,
        version: Option<CommitNumber>,
    ) -> impl std::future::Future<Output = Result<Option<DataTree>, NorthError>> + Send {
        Engine::read_config(self.server, id, version)
    }

    fn compute_plan(
        &self,
        id: &DeviceId,
        target: ModificationTarget,
    ) -> impl std::future::Future<Output = Result<Plan, NorthError>> + Send {
        Engine::compute_plan(self.server, id, target)
    }

    fn apply_plan(
        &self,
        plan: &Plan,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl std::future::Future<Output = Result<ApplicationReport, NorthError>> + Send {
        Engine::apply_plan(self.server, plan, fingerprint, message, author)
    }

    fn log(
        &self,
        device: Option<&DeviceId>,
    ) -> impl std::future::Future<Output = Result<Vec<CommitSummary>, NorthError>> + Send {
        Engine::log(self.server, device)
    }

    fn detail_commit(
        &self,
        number_value: CommitNumber,
    ) -> impl std::future::Future<Output = Result<Option<DetailCommit>, NorthError>> + Send {
        Engine::detail_commit(self.server, number_value)
    }
}

impl ServerCore {
    /// `generate-profile`: permission, NACM (`exec` on the `generate-profile` token), cluster guard,
    /// then the profile proposal is written by the server.
    async fn generate_profile_internal(
        &self,
        identity: &nos_north::tls::Identity,
        device: DeviceId,
        options: nos_north::tls::OptionsProfilNord,
    ) -> Result<nos_north::tls::DeviceResult, NorthError> {
        let target = nos_north::tls::NorthboundTarget::Device {
            id: device.clone(),
            path: nos_data::path::DataPath::root(),
        };
        if let Some(nacm) = &self.nacm_equipements
            && let Err(error) =
                nacm.authorize_command(identity, device.as_str(), "generate-profile")
        {
            crate::observability::observe_nacm_denial("cli");
            return Err(error);
        }
        nos_north::tls::Core::authorize(
            self,
            identity,
            nos_north::tls::AccessAction::Write,
            &target,
        )?;
        self.keep_cluster_write()?;
        let text = self
            .server
            .generate_profile_for_device(&device, &options, &identity.name)
            .await?;
        Ok(nos_north::tls::DeviceResult {
            text,
            succeeded: true,
        })
    }

    /// Device management requested by the CLI: same store and same process as the
    /// RESTCONF and NETCONF gates; permission requested first, writes refused on a cluster follower.
    async fn manage_internal_device(
        &self,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::DeviceRequest,
    ) -> Result<nos_north::tls::DeviceResult, NorthError> {
        self.manage_internal_device_with(identity, request, None)
            .await
    }

    /// [`Self::manage_internal_device`] with the depth of a lower node check: `None` takes
    /// `deep_by_default` of the configuration.
    async fn manage_internal_device_with(
        &self,
        identity: &nos_north::tls::Identity,
        request: nos_north::tls::DeviceRequest,
        deep: Option<bool>,
    ) -> Result<nos_north::tls::DeviceResult, NorthError> {
        use nos_north::tls::{AccessAction, DeviceRequest, DeviceResult};
        let target = nos_north::tls::NorthboundTarget::Device {
            id: request.device().clone(),
            path: nos_data::path::DataPath::root(),
        };
        if let Some(nacm) = &self.nacm_equipements
            && let Err(error) = nacm.authorize(identity, &request)
        {
            crate::observability::observe_nacm_denial("cli");
            return Err(error);
        }
        nos_north::tls::Core::authorize(self, identity, request.action(), &target)?;
        if request.action() == AccessAction::Write {
            self.keep_cluster_write()?;
        }
        let author = identity.name.clone();
        let sanitize_compare = matches!(request, DeviceRequest::CompareConfig(_));
        let engine = AuthorEngine {
            core: self,
            server: &self.server,
            identity,
            author: author.clone(),
            sanitize_compare,
        };
        let simple = |text: String| DeviceResult {
            text,
            succeeded: true,
        };
        // A node of the bottom stage is synchronized through the cross-stage code (shallow or deep),
        // not through the plain device path: the same three commands, another engine.
        if let Some(top) = self.server.lsa_top()
            && let Some(action) = lower_action_of(&request)
            && let Some(entry) = top.lower_node_of(request.device())
        {
            let target = self
                .server
                .lsa_sync_target(
                    &entry.id,
                    &entry.inventory_device,
                    top.is_locked(&entry.id),
                    &author,
                )
                .await?;
            let outcome = top
                .run_action(action, target, &author, deep)
                .await
                .map_err(|error| NorthError::Usage {
                    message: describe_failure(&error),
                })?;
            if matches!(action, crate::lsa_wiring::LowerAction::SyncFrom) && outcome.succeeded {
                self.server.record_sync_status(request.device(), "in-sync");
            }
            return Ok(DeviceResult {
                text: outcome.text,
                succeeded: outcome.succeeded,
            });
        }
        match request {
            DeviceRequest::Declare(record) => {
                let pending_ag = self
                    .onboarding_candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .authgroups
                    .iter()
                    .filter(|(_, edit)| !edit.deleted)
                    .map(|(name, _)| name.clone())
                    .collect::<BTreeSet<_>>();
                self.server
                    .declare_device_cli(record, &author, &pending_ag)
                    .map(simple)
            }
            DeviceRequest::Remove(id) => {
                let number_value = Engine::remove_device(&engine, &id, &author).await?;
                Ok(simple(format!("{id} : removed (commit {number_value})\n")))
            }
            DeviceRequest::RecoverHostKeys(id) => self
                .server
                .recover_host_keys_cli(&id, &author)
                .await
                .map(simple),
            DeviceRequest::SyncFrom(id) => execute_text(&engine, &id, "sync-from").await,
            DeviceRequest::LoadModels(id) => execute_text(&engine, &id, "load-models").await,
            DeviceRequest::CheckSync(id) => execute_text(&engine, &id, "check-sync").await,
            DeviceRequest::CompareConfig(id) => execute_text(&engine, &id, "compare-config").await,
            DeviceRequest::Migrate {
                device,
                new_ned_id,
                dry_run,
                no_networking,
                verbose,
            } => self
                .server
                .migrate_device(
                    &device,
                    &new_ned_id,
                    dry_run,
                    no_networking,
                    verbose,
                    &author,
                )
                .await
                .map(|report| simple(render_migration_report(&device, &report))),
        }
    }
}

/// Physical targets explicitly named by service data and matched by the placement map. Schema leaf
/// names are irrelevant: NSO packages are free to call these leaves anything.
fn lsa_dispatch_inputs(data: &DataTree, top: &crate::lsa_wiring::TopWiring) -> Vec<DeviceId> {
    let map = top.map();
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for (_, view) in data.browse() {
        let Some(value) = view.value() else {
            continue;
        };
        if let Ok(id) = DeviceId::new(&value.canonical_form())
            && map.lower_node_for(&id).is_ok()
            && seen.insert(id.clone())
        {
            targets.push(id);
        }
    }
    targets
}

/// The cross-stage action behind a `device` command, if it is one of the three that LSA serves.
fn lower_action_of(
    request: &nos_north::tls::DeviceRequest,
) -> Option<crate::lsa_wiring::LowerAction> {
    use crate::lsa_wiring::LowerAction;
    use nos_north::tls::DeviceRequest;
    match request {
        DeviceRequest::SyncFrom(_) => Some(LowerAction::SyncFrom),
        DeviceRequest::CheckSync(_) => Some(LowerAction::CheckSync),
        DeviceRequest::CompareConfig(_) => Some(LowerAction::CompareConfig),
        DeviceRequest::Declare(_)
        | DeviceRequest::Remove(_)
        | DeviceRequest::LoadModels(_)
        | DeviceRequest::RecoverHostKeys(_)
        | DeviceRequest::Migrate { .. } => None,
    }
}

fn render_migration_report(
    device: &DeviceId,
    report: &nos_devices::migration::MigrationReport,
) -> String {
    let mut text = String::new();
    for modified in &report.modified_paths {
        let _ = writeln!(text, "modified-path {{");
        let _ = writeln!(text, "  path {}", modified.path);
        let _ = writeln!(text, "  info {}", modified.info);
        let _ = writeln!(
            text,
            "  backward-compatible {}",
            modified.backward_compatible
        );
        let _ = writeln!(text, "}}");
    }
    if !report.affected_services.is_empty() {
        let _ = writeln!(
            text,
            "affected-services [ {} ]",
            report.affected_services.join(" ")
        );
    }
    if let Some(info) = &report.info {
        let _ = writeln!(text, "info {info}");
    } else if report.dry_run {
        let _ = writeln!(text, "info dry-run: no changes committed");
    } else {
        let _ = writeln!(text, "{device}: migrated");
    }
    text
}

/// Runs the offline command `device <id> <action>` on the running server and returns its text
/// (errors then result); "success" = exit code 0.
async fn execute_text(
    engine: &AuthorEngine<'_>,
    id: &DeviceId,
    action: &str,
) -> Result<nos_north::tls::DeviceResult, NorthError> {
    let args = vec!["device".to_owned(), id.to_string(), action.to_owned()];
    let (mut output, mut errors) = (Vec::<u8>::new(), Vec::<u8>::new());
    let code = nos_north::commands::execute(&args, engine, &mut output, &mut errors).await;
    let mut text = String::from_utf8_lossy(&errors).into_owned();
    text.push_str(&String::from_utf8_lossy(&output));
    Ok(nos_north::tls::DeviceResult {
        text,
        succeeded: code == nos_north::commands::ExitCode::Success,
    })
}

/// Error of a profile generation (name, existing file, write failure).
fn profile_generation_error(message: String) -> NorthError {
    NorthError::Protocol {
        error_type: nos_north::errors::ErrorType::Application,
        label: nos_north::errors::ErrorLabel::OperationFailed,
        path: None,
        message,
        app_tag: None,
        info: Vec::new(),
    }
}

fn announced_module_namespaces(capabilities: &[String]) -> BTreeSet<(&str, &str)> {
    capabilities
        .iter()
        .filter_map(|capability| {
            let (namespace, query) = capability.split_once('?')?;
            let module = query
                .split('&')
                .find_map(|parameter| parameter.strip_prefix("module="))?;
            (!namespace.is_empty() && !module.is_empty()).then_some((module, namespace))
        })
        .collect()
}

impl Server {
    /// Reads the device (NETCONF capabilities and schema list, same session settings, host key
    /// check and secrets as `sync-from`) and writes `<profiles>/<name>/profil.yaml`, a proposal
    /// for a declarative profile. An existing file is refused unless `options.overwrite`.
    /// `registre.yaml` is never modified. Returns the text to show.
    pub async fn generate_profile_for_device(
        &self,
        id: &DeviceId,
        options: &nos_north::tls::OptionsProfilNord,
        author: &str,
    ) -> Result<String, NorthError> {
        use std::io::Write as _;
        let generation = nos_connect::profil_genere::OptionsGeneration {
            name: options.name.clone(),
            brand: options.brand.clone(),
            model: options.model.clone(),
            family: options.family.clone(),
        };
        nos_connect::profil_genere::validate_profile_name(&generation.name).map_err(|_| {
            profile_generation_error(
                "invalid profile name (lowercase letters, digits and « - », 63 characters at most)"
                    .to_owned(),
            )
        })?;
        let (eq, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
        let target = self.resolve_device_ssh_target(&eq, Some(author))?;
        let connector = NetconfConnector::per_profile(
            self.profile_for_device(&eq, profile)
                .map_err(NorthError::Device)?,
        );
        let mut session = connector.open(&target, None).await.map_err(|e| {
            NorthError::Device(Box::new(DeviceError::from_connection(eq.id.clone(), e)))
        })?;
        let proposal =
            nos_connect::profil_genere::generer_depuis_session(&mut session, &generation).await;
        if let Err(e) = session.close().await {
            tracing::warn!(device = %eq.id, error = %e, "failed to close NETCONF session");
        }
        let proposal = proposal.map_err(|e| {
            NorthError::Device(Box::new(DeviceError::from_connection(eq.id.clone(), e)))
        })?;

        let folder = self.profiles_dir.join(&generation.name);
        let file = folder.join("profil.yaml");
        std::fs::create_dir_all(&folder).map_err(|e| {
            profile_generation_error(format!(
                "cannot create folder {} : {}",
                folder.display(),
                e.kind()
            ))
        })?;
        let mut open = std::fs::OpenOptions::new();
        open.write(true);
        if options.overwrite {
            open.create(true).truncate(true);
        } else {
            open.create_new(true);
        }
        let mut handle = open.open(&file).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                profile_generation_error(format!(
                    "profile {} already exists ({}) ; rerun with the overwrite option to replace it",
                    generation.name,
                    file.display()
                ))
            } else {
                profile_generation_error(format!(
                    "cannot write {} : {}",
                    file.display(),
                    e.kind()
                ))
            }
        })?;
        handle
            .write_all(proposal.yaml.as_bytes())
            .and_then(|()| handle.sync_all())
            .map_err(|e| {
                profile_generation_error(format!("cannot write {} : {}", file.display(), e.kind()))
            })?;
        tracing::info!(
            device = %eq.id,
            profile = %generation.name,
            author = %author,
            "profile proposal written"
        );
        let mut text = format!("{id} : proposed profile written to {}\n", file.display());
        for warning in &proposal.warnings {
            text.push_str(&format!("warning : {warning}\n"));
        }
        text.push_str(&format!(
            "next step : review and complete the file, then add {} to registre.yaml with level: communautaire ; the server must admit profiles marked communautaire\n",
            generation.name
        ));
        Ok(text)
    }

    fn profile_names(&self) -> Vec<String> {
        self.profiles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .names()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// Re-reads the YAML profiles directory in place so behavioral updates take effect for
    /// existing devices without restarting the daemon or recreating inventory entries.
    ///
    /// On error, the previously loaded profiles stay active.
    pub fn reload_profiles(&self) -> Result<usize> {
        let reloaded = inspect_server_profiles_with_levels(
            &self.profiles_dir,
            self.admit_community_profiles,
            &self.support_levels,
        )?;
        let count = reloaded.registry.names().len();
        *self
            .profiles
            .write()
            .unwrap_or_else(PoisonError::into_inner) = reloaded.registry;
        *self
            .rejected_profiles
            .write()
            .unwrap_or_else(PoisonError::into_inner) = reloaded.rejected;
        Ok(count)
    }

    /// Adds the device (address, profile and credentials required; host key to be fetched later) or
    /// modifies only the fields entered for a known device.
    fn declare_device_cli(
        &self,
        mut record: nos_north::tls::NorthDeviceRecord,
        author: &str,
        pending_authgroups: &BTreeSet<String>,
    ) -> Result<String, NorthError> {
        use nos_devices::inventory::{CredentialsSource, DeviceModification};
        let error = |e: DeviceError| NorthError::Device(Box::new(e));
        let inventory = Inventory::on(&self.store);
        let profiles = self.profile_names();
        let id = record.id.clone();
        let source = |(user, password): (String, String)| -> Result<CredentialsSource, NorthError> {
            if user == "\u{1f}AUTHGROUP" {
                let ag_name =
                    nos_devices::authgroups::AuthgroupName::new(&password).map_err(error)?;
                let exists = nos_devices::authgroups::AuthgroupStore::on(&self.store)
                    .get_summary(&ag_name)
                    .map_err(error)?
                    .is_some()
                    || pending_authgroups.contains(ag_name.as_str());
                if !exists {
                    return Err(error(DeviceError::UnknownAuthgroup {
                        device: Some(id.clone()),
                        authgroup: password,
                    }));
                }
                Ok(CredentialsSource::Authgroup(password))
            } else {
                Ok(CredentialsSource::Environment { user, password })
            }
        };
        let pending_ned_id = match record.profile.take() {
            Some(value) => match value
                .strip_prefix("\u{1f}NEDID:")
                .and_then(|value| value.split_once("\u{1f}PROFILE:"))
            {
                Some((ned_id, profile)) => {
                    record.profile = (!profile.is_empty()).then(|| profile.to_owned());
                    Some(ned_id.to_owned())
                }
                None => {
                    record.profile = Some(value);
                    None
                }
            },
            None => None,
        };
        let ned_id = pending_ned_id
            .as_deref()
            .map(|value| self.canonical_ned_id(value))
            .transpose()?;
        if inventory.obtain(&id).map_err(error)?.is_none() {
            let (Some(address), Some(identifiers)) = (record.address, record.identifiers) else {
                return Err(device_cli_error(format!(
                    "{id} : address and credentials are required for a new device"
                )));
            };
            let profile = record.profile.unwrap_or_else(|| {
                if ned_id.is_some() {
                    nos_connect::profile::NED_ID_DEFAULT_PROFILE.to_owned()
                } else {
                    String::new()
                }
            });
            if profile.is_empty() {
                return Err(device_cli_error(format!(
                    "{id} : a profile or a loaded ned-id is required for a new device"
                )));
            }
            self.check_adapter_profile(&id, &profile)
                .map_err(NorthError::Device)?;
            let mut device = Device::new(
                id.as_str(),
                &address,
                &profile,
                source(identifiers)?,
                FINGERPRINT_TO_RECOVER,
            )
            .map_err(error)?;
            if let Some(port) = record.port {
                device = device.with_port(port);
            }
            let number_value = if let Some(ned_id) = ned_id.as_deref() {
                inventory.add_with_ned_id(device, ned_id, &profiles, author, now())
            } else {
                inventory.add(device, &profiles, author, now())
            }
            .map_err(error)?;
            if let Some(ned_id) = ned_id.as_deref() {
                self.set_service_ned_id(&id, Some(ned_id));
            }
            return Ok(format!(
                "{id}: added (commit {number_value}) ; next step : devices device {id} ssh fetch-host-keys\n"
            ));
        }
        if let Some(profile) = &record.profile {
            self.check_adapter_profile(&id, profile)
                .map_err(NorthError::Device)?;
        }
        let modification = DeviceModification {
            host: record.address,
            port: record.port,
            profile: record.profile,
            fingerprint_host: None,
            identifiers: record.identifiers.map(source).transpose()?,
        };
        let changed = if let Some(ned_id) = ned_id.as_deref() {
            inventory.modify_and_set_ned_id(&id, modification, ned_id, &profiles, author, now())
        } else {
            inventory.modify(&id, modification, &profiles, author, now())
        }
        .map_err(error)?;
        if let Some(ned_id) = ned_id.as_deref() {
            self.set_service_ned_id(&id, Some(ned_id));
        }
        match changed {
            Some(number_value) => Ok(format!("{id} : modified (commit {number_value})\n")),
            None => Ok(format!("{id} : unchanged\n")),
        }
    }

    fn known_ned_entries(
        &self,
        server_schema: Option<&YangContext>,
    ) -> Vec<(String, String, Vec<String>)> {
        let loader = self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(set) = loader.and_then(|loader| loader.set()) else {
            return Vec::new();
        };
        let mut entries = set
            .ned_schemas
            .iter()
            .map(|(identity, schema)| {
                let canonical = identity.to_string();
                let server_module = server_schema.and_then(|ctx| {
                    ctx.modules_ref().iter().find(|module| {
                        module.namespace == identity.namespace && module.name != "nos-ned-identity"
                    })
                });
                let ned_module = schema.modules_ref().iter().find(|module| {
                    module.namespace == identity.namespace && module.name != "nos-ned-identity"
                });
                let display_prefix = server_module
                    .map(|m| m.name.as_str())
                    .or_else(|| ned_module.map(|m| m.name.as_str()))
                    .unwrap_or(identity.name.as_str());
                let display = format!("{display_prefix}:{}", identity.name);

                let mut prefixes = BTreeSet::new();
                prefixes.insert(identity.name.clone());
                prefixes.insert("nedid".to_owned());
                for module in schema
                    .modules_ref()
                    .iter()
                    .filter(|module| module.namespace == identity.namespace)
                {
                    prefixes.insert(module.name.clone());
                    prefixes.insert(module.path_prefix.clone());
                }
                if let Some(module) = server_module {
                    prefixes.insert(module.name.clone());
                    prefixes.insert(module.path_prefix.clone());
                }
                let aliases = prefixes
                    .into_iter()
                    .map(|prefix| format!("{prefix}:{}", identity.name))
                    .collect::<Vec<_>>();
                (canonical, display, aliases)
            })
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| a.1.cmp(&b.1));
        entries
    }

    pub(super) fn list_known_ned_ids(&self, server_schema: Option<&YangContext>) -> Vec<String> {
        self.known_ned_entries(server_schema)
            .into_iter()
            .map(|(_, display, _)| display)
            .collect()
    }

    fn canonical_ned_id(&self, input: &str) -> Result<String, NorthError> {
        self.canonical_ned_id_with_schema(input, None)
    }

    pub(super) fn canonical_ned_id_with_schema(
        &self,
        input: &str,
        server_schema: Option<&YangContext>,
    ) -> Result<String, NorthError> {
        let known = self.known_ned_entries(server_schema);
        if let Some((canonical, _, _)) = known.iter().find(|(id, _, _)| id == input) {
            return Ok(canonical.clone());
        }
        if let Some((canonical, _, _)) = known
            .iter()
            .find(|(_, _, aliases)| aliases.iter().any(|alias| alias == input))
        {
            return Ok(canonical.clone());
        }
        let local_matches = known
            .iter()
            .filter(|(canonical, _, _)| {
                canonical
                    .rsplit_once(':')
                    .is_some_and(|(_, name)| name == input)
            })
            .collect::<Vec<_>>();
        if let [(canonical, _, _)] = local_matches.as_slice() {
            return Ok(canonical.clone());
        }
        let choices = if known.is_empty() {
            "none".to_owned()
        } else {
            known
                .iter()
                .map(|(_, display, _)| display.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        Err(NorthError::Protocol {
            error_type: nos_north::errors::ErrorType::Application,
            label: nos_north::errors::ErrorLabel::InvalidValue,
            path: None,
            message: format!("unknown ned-id '{input}'; known loaded NETCONF ned-ids: {choices}"),
            app_tag: None,
            info: Vec::new(),
        })
    }

    pub(super) fn refresh_device_ned_cache(&self, id: &DeviceId, ned_id: Option<&str>) {
        self.set_service_ned_id(id, ned_id);
        {
            let mut schemas = self.lock_schemas();
            schemas.by_device.remove(id);
            schemas.ned_warnings.remove(id);
        }
        if let Ok(Some(device)) = Inventory::on(&self.store).obtain(id)
            && let Ok(Some(schema)) = self.ned_schema_for_device(&device)
        {
            self.publish_service_schema(id, &schema);
            self.record_schema(id, device.capabilities, schema);
        }
    }

    /// `ssh fetch-host-keys`: probes the remote SSH host key without sending credentials and
    /// reconciles it under strict TOFU policy.
    async fn recover_host_keys_cli(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> Result<String, NorthError> {
        match self
            .fetch_device_host_key(id, onboarding::HostKeyFetchPolicy::TofuStrict, author)
            .await?
        {
            onboarding::HostKeyFetchOutcome::Updated { fingerprint, .. } => {
                Ok(format!("{id} : host key recorded {fingerprint}\n"))
            }
            onboarding::HostKeyFetchOutcome::Unchanged { fingerprint } => {
                Ok(format!("{id} : host key unchanged {fingerprint}\n"))
            }
            onboarding::HostKeyFetchOutcome::ChangedRefused { expected, received } => {
                Err(onboarding::onboarding_protocol_error(
                    nos_north::errors::ErrorLabel::OperationFailed,
                    format!(
                        "{id} : host key changed (expected {expected}, received {received}); rerun with replace to rotate"
                    ),
                ))
            }
        }
    }
}

fn observe_listener_call<T>(
    identity: &nos_north::tls::Identity,
    outcome: &Result<T, NorthError>,
    start: std::time::Instant,
    transaction_id: Option<String>,
) {
    let listener = identity.listener.name();
    let span = crate::observability::span_request_j4(
        listener,
        &identity.name,
        &identity.address.to_string(),
        None,
    );
    if let Some(transaction_id) = transaction_id.as_deref() {
        span.record("transaction_id", transaction_id);
    }
    let _guard = span.enter();
    let duration_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
    match outcome {
        Ok(_) => tracing::info!(
            outcome = "success",
            duration_ms,
            "request handled by the core"
        ),
        // The text of the error is the one the caller receives: bounded, with no configuration data.
        Err(error) => tracing::info!(
            outcome = "erreur",
            duration_ms,
            error = %describe_failure(error),
            "request handled by the core"
        ),
    }
    let error_tag = outcome.as_ref().err().and_then(|error| match error {
        NorthError::Protocol { label, .. } => Some(label.text()),
        _ => None,
    });
    crate::observability::observe_request_j4(listener, outcome.is_ok(), error_tag, start.elapsed());
}

#[derive(Default)]
struct SchemasState {
    by_fingerprint: HashMap<SchemaFingerprint, Arc<YangContext>>,
    by_device: HashMap<DeviceId, (Vec<String>, Arc<YangContext>)>,
    recent_closures: HashMap<DeviceId, Vec<CommitNumber>>,
    /// Last known synchronization state per device (`in-sync`, `out-of-sync`, `unknown`) and the
    /// time (milliseconds since the epoch) of the `sync-from` or `check-sync` that set it. Kept in
    /// memory only: it is shown by `show devices list` and starts empty after a restart.
    sync_status: HashMap<DeviceId, (&'static str, u64)>,
    ned_warnings: HashMap<DeviceId, String>,
}

/// J1 engine opening the store and the configured paths.
pub struct Server {
    data: PathBuf,
    store: Arc<Store>,
    audit_log: Arc<nos_store::audit::AuditLog>,
    table_alarms: Arc<nos_devices::alarms::AlarmTable>,
    /// Security rules checked before every application (`rules` section); `None`: no rule.
    rules: Option<Arc<nos_txn::rules::RuleRegistry>>,
    /// Rights of the committing user for the rules (exemptions); unset: nobody holds a right.
    rule_permissions: std::sync::OnceLock<Arc<dyn nos_txn::rules::PermissionControl>>,
    adapters: Option<AdaptersRuntime>,
    profiles: std::sync::RwLock<ProfileRegistry>,
    rejected_profiles: std::sync::RwLock<BTreeMap<String, String>>,
    profiles_dir: PathBuf,
    admit_community_profiles: bool,
    support_levels: BTreeMap<String, String>,
    local_models_roots: Vec<PathBuf>,
    yang_file_max_mib: u64,
    compiled_schemas: onboarding::CompiledSchemaCache,
    master_key_override: Mutex<Option<Arc<MasterKey>>>,
    cache_schemas_dir: PathBuf,
    cache: CacheSchemas,
    schemas: Mutex<SchemasState>,
    locks: LockManager,
    settings: TransactionSettings,
    transactions: Mutex<HashMap<nos_txn::tracked::IdTransaction, Transaction>>,
    return_prepared: Mutex<Option<PrepareReturn>>,
    services_registry: Arc<ServicePointRegistry>,
    nano_callbacks: Arc<nos_services::nano::NanoCallbackRegistry>,
    nano_engine: Mutex<Option<nos_services::nano::NanoEngine>>,
    nano_post_action_executor: Mutex<Option<Arc<dyn nos_services::nano::PostActionExecutor>>>,
    nano_reactive_in_progress: std::sync::atomic::AtomicBool,
    packages: Vec<PackageState>,
    schemas_services: Arc<SchemaServices>,
    memory_services: Mutex<Option<ServiceMemory>>,
    /// Candidate server configuration supplied by the northbound facade to service templates.
    server_candidate_data: Mutex<Option<Vec<u8>>>,
    loader_j6: Mutex<Option<Arc<nos_compat::loader::Loader>>>,
    bridge_j6: Mutex<Option<Arc<nos_compat::python_bridge::PythonBridge>>>,
    /// Northbound schema used to decode running kicker configuration after commits.
    kicker_schema: Mutex<Option<Arc<YangContext>>>,
    /// Operational values committed by writable Python MAAPI transactions.
    operational_data: Mutex<Option<DataTree>>,
    /// Paths removed by writable Python MAAPI transactions.
    operational_deleted: Mutex<Vec<nos_data::path::DataPath>>,
    /// Serializes applies from writable Python MAAPI transactions.
    operational_write_lock: tokio::sync::Mutex<()>,
    /// Serializes manual `nos-resource-manager` RPC transactions (`allocate-id`, `allocate-ip`,
    /// `release-allocation`).
    resource_rpc_lock: tokio::sync::Mutex<()>,
    /// LSA wiring of a top node (WP1018); `None` without an `lsa:` section or in the role lower.
    lsa_top: Mutex<Option<Arc<crate::lsa_wiring::TopWiring>>>,
    /// Lower nodes whose kept copy is behind: the two-stage queue changed them without writing the
    /// copy. The value is the number of the latest element that touched the node.
    lsa_dirty: Mutex<BTreeMap<DeviceId, u64>>,
    /// Attached Raft cluster node for southbound fencing and user replication.
    cluster_node: Mutex<Option<Arc<crate::cluster::ClusterNode>>>,
    /// Shared user database synchronized with `"aaa/users_v1"`.
    synced_users: Mutex<Option<Arc<std::sync::RwLock<nos_north::users::UserBase>>>>,
    /// Shared northbound authenticator invalidated when `"aaa/users_v1"` updates.
    synced_auth: Mutex<Option<Arc<nos_north::users::LocalAuthenticator>>>,
    /// Post-commit wakeup notifier for the asynchronous Git exporter.
    git_export_notify: Arc<tokio::sync::Notify>,
    /// Optional deterministic pre-write southbound fencing hook for HA integration tests.
    pre_southbound_write_hook: Mutex<Option<crate::cluster::PreSouthboundWriteHook>>,
}

#[derive(Default)]
struct SchemaServices {
    by_device: Mutex<BTreeMap<String, Arc<YangContext>>>,
    by_package: Mutex<BTreeMap<String, Arc<YangContext>>>,
    package_yang_paths: Mutex<BTreeMap<String, Vec<PathBuf>>>,
    profiles: Mutex<HashMap<String, String>>,
    ned_ids: Mutex<HashMap<String, String>>,
}

#[derive(Clone, Copy)]
enum ServiceOperationKind {
    Create,
    Modify,
    Delete,
    Redeploy,
}

/// Fine-grained service instance lock guard kept during application.
pub struct ServiceLockGuard {
    _guard: LockGuard,
}

impl FournisseurSchemasService for SchemaServices {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(device)
            .cloned()
    }
    fn profile(&self, device: &str) -> Option<String> {
        self.profiles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(device)
            .cloned()
    }
    fn ned_id(&self, device: &str) -> Option<String> {
        self.ned_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(device)
            .cloned()
    }
    fn devices(&self) -> Vec<String> {
        self.by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }
}

impl Server {
    /// Returns a counted reference to the store for starting the Raft transport.
    pub fn shared_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    /// Configures an in-memory [`MasterKey`] on this server instance (used when embedding `Server`
    /// without process-wide environment variables).
    pub fn set_master_key(&self, key: MasterKey) {
        *self
            .master_key_override
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(key));
    }

    pub(super) fn effective_master_key(&self) -> Result<Option<Arc<MasterKey>>, NorthError> {
        if let Some(key) = self
            .master_key_override
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Ok(Some(key));
        }
        optional_master_key().map(|opt| opt.map(Arc::new))
    }

    /// Attaches a package loader for commands run outside the daemon.
    pub fn attach_loader_j6(&self, loader: Arc<nos_compat::loader::Loader>) {
        *self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(loader);
        self.refresh_service_schemas_with_ned_identities();
    }

    /// Analyzes or performs a NED migration. Network reads are bounded and closed on every path.
    pub async fn migrate_device(
        &self,
        id: &DeviceId,
        raw_ned_id: &str,
        dry_run: bool,
        no_networking: bool,
        verbose: bool,
        author: &str,
    ) -> Result<nos_devices::migration::MigrationReport, NorthError> {
        let new_ned_id = self.canonical_ned_id(raw_ned_id)?;
        let inventory = Inventory::on(&self.store);
        inventory
            .obtain(id)
            .map_err(|error| NorthError::Device(Box::new(error)))?
            .ok_or_else(|| {
                NorthError::Device(Box::new(DeviceError::UnknownDevice { id: id.clone() }))
            })?;
        let old_ned_id = inventory
            .ned_id(id)
            .map_err(|error| NorthError::Device(Box::new(error)))?
            .ok_or_else(|| unconnected_operation_error("device has no current NED identity"))?;
        let schema_for_id = |text: &str| {
            let (namespace, name) = text.rsplit_once(':')?;
            let identity = nos_compat::meta_package::NedIdentity::new(namespace, name);
            self.loader_j6
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .and_then(|loader| loader.ned_schema(&identity))
        };
        let old_schema = schema_for_id(&old_ned_id)
            .ok_or_else(|| unconnected_operation_error("current NED schema is not loaded"))?;
        let target_schema = schema_for_id(&new_ned_id)
            .ok_or_else(|| unconnected_operation_error("target NED schema is not loaded"))?;
        let stored =
            self.store
                .read_config(id, &old_schema)
                .map_err(|error| NorthError::Protocol {
                    error_type: nos_north::errors::ErrorType::Application,
                    label: nos_north::errors::ErrorLabel::OperationFailed,
                    path: None,
                    message: format!("cannot read the local device configuration: {error}"),
                    app_tag: None,
                    info: Vec::new(),
                })?;
        let conversion = match stored.as_ref() {
            Some(copy) => Some(
                nos_devices::migration::convert_local_config(&copy.tree, &target_schema).map_err(
                    |_| unconnected_operation_error("target NED schema validation failed"),
                )?,
            ),
            None => None,
        };
        let mut affected = BTreeSet::new();
        let memory = load_memory_store(&self.store)
            .map_err(|_| unconnected_operation_error("service impact data is unavailable"))?;
        if let Some(conversion) = &conversion {
            for instance in memory.instances() {
                let devices = memory.device_instances(&instance).map_err(|_| {
                    unconnected_operation_error("service impact data is unavailable")
                })?;
                if !devices.contains(&id.to_string()) {
                    continue;
                }
                let modifications = memory.modifications(&instance).map_err(|_| {
                    unconnected_operation_error("service impact data is unavailable")
                })?;
                if modifications.iter().any(|modification| {
                    modification.device == id.as_str()
                        && conversion.modified_paths.iter().any(|changed| {
                            migration_paths_overlap(&modification.path, &changed.path)
                        })
                }) {
                    let service = instance.text();
                    affected.insert(if verbose {
                        service.to_owned()
                    } else {
                        service
                            .split_once('[')
                            .map_or(service, |(path, _)| path)
                            .to_owned()
                    });
                }
            }
        }
        let (migrated_config, capabilities_update) = if no_networking {
            (conversion.as_ref().map(|value| value.config.clone()), None)
        } else {
            let (eq, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
            if adapter_settings(profile).is_some()
                || !matches!(
                    profile.transport_principal(),
                    nos_connect::profile::ProfileTransport::Netconf(_)
                )
            {
                return Err(unconnected_operation_error(
                    "NED migration requires a NETCONF device",
                ));
            }
            let target = self.resolve_device_ssh_target(&eq, Some(author))?;
            let connector = NetconfConnector::per_profile(profile.clone());
            let mut session =
                tokio::time::timeout(Duration::from_secs(20), connector.open(&target, None))
                    .await
                    .map_err(|_| unconnected_operation_error("timed out connecting to the device"))?
                    .map_err(|error| {
                        NorthError::Device(Box::new(DeviceError::from_connection(
                            id.clone(),
                            error,
                        )))
                    })?;
            let capabilities = session.capabilities().all_of_them.clone();
            let settings_result = match session.settings().cloned() {
                Some(settings) => Ok(settings),
                None => profile
                    .effective_settings(session.capabilities())
                    .map_err(|error| {
                        NorthError::Device(Box::new(DeviceError::from_connection(
                            id.clone(),
                            error,
                        )))
                    }),
            };
            let mut settings = match settings_result {
                Ok(settings) => settings,
                Err(error) => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), session.close()).await;
                    return Err(error);
                }
            };
            settings.read_filters = Self::ned_config_read_filters(&target_schema, &capabilities);
            session.update_settings(settings.clone());
            let read = match tokio::time::timeout(
                Duration::from_secs(20),
                nos_devices::sync::read_device_config(id, &mut session, &settings, &target_schema),
            )
            .await
            {
                Ok(Ok(config)) => Ok(config),
                Ok(Err(error)) => Err(NorthError::Device(Box::new(error))),
                Err(_) => Err(unconnected_operation_error(
                    "timed out reading the device configuration",
                )),
            };
            match tokio::time::timeout(Duration::from_secs(5), session.close()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::warn!(device = %id, error = %error, "failed to close migration NETCONF session")
                }
                Err(_) => {
                    tracing::warn!(device = %id, "timed out closing migration NETCONF session")
                }
            }
            (Some(read?), Some(capabilities))
        };
        let mut report = nos_devices::migration::MigrationReport {
            modified_paths: conversion
                .as_ref()
                .map(|value| value.modified_paths.clone())
                .unwrap_or_default(),
            affected_services: affected.into_iter().collect(),
            info: None,
            dry_run,
            migrate_result: Vec::new(),
        };
        if dry_run {
            return Ok(report);
        }
        inventory
            .migrate_ned_id(
                id,
                &new_ned_id,
                migrated_config,
                capabilities_update.as_deref(),
                author,
                now(),
            )
            .map_err(|error| NorthError::Device(Box::new(error)))?;
        self.refresh_device_ned_cache(id, Some(&new_ned_id));
        report.info = Some("affected services should be re-deployed".to_owned());
        Ok(report)
    }

    /// Registers an external (Python VM) nano-service state callback on the server.
    pub fn record_external_nano_callback(
        &self,
        point: &str,
        componenttype: &str,
        state: &str,
        callback: Arc<dyn nos_services::nano::ExternalNanoCallback>,
    ) {
        self.nano_callbacks
            .register_external(point, componenttype, state, callback);
    }

    /// Attaches a [`nos_services::nano::PostActionExecutor`] used to drain queued nano-service
    /// post-actions automatically after commits.
    pub fn set_nano_post_action_executor(
        &self,
        executor: Arc<dyn nos_services::nano::PostActionExecutor>,
    ) {
        *self
            .nano_post_action_executor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(executor);
    }

    /// Returns `true` if `point` is served by a nano-service behavior tree.
    pub fn is_nano_servicepoint(&self, point: &str) -> bool {
        self.nano_engine
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|engine| engine.models().is_nano_servicepoint(point))
    }

    /// Runs a closure with exclusive mutable access to the server's nano-service engine (if any
    /// nano-service packages are loaded).
    pub fn with_nano_engine<R>(
        &self,
        f: impl FnOnce(&mut nos_services::nano::NanoEngine) -> R,
    ) -> Option<R> {
        let mut guard = self
            .nano_engine
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.as_mut().map(f)
    }

    /// Returns the CLI-formatted operational plan for a nano-service instance (`show services <svc> <key> plan`).
    pub fn show_nano_plan(
        &self,
        instance: &IdInstance,
        service_label: &str,
        key: &str,
    ) -> Option<String> {
        let guard = self
            .nano_engine
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let engine = guard.as_ref()?;
        let plan = engine.plan(instance)?;
        Some(plan.render_cli(service_label, key))
    }

    /// Returns the CLI-formatted `side-effect-queue` (`show side-effect-queue`).
    pub fn show_side_effect_queue(&self) -> String {
        let guard = self
            .nano_engine
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match guard.as_ref() {
            Some(engine) => engine.side_effect_queue().render_cli(),
            None => "% No entries found.\n".to_owned(),
        }
    }

    /// Writes operational data for all active nano-service plans, `/tailf-ncs:zombies`, and
    /// `/tailf-ncs:side-effect-queue` into `tree` (used by `read_state` for CLI, RESTCONF, NETCONF).
    pub fn write_nano_operational_state(&self, tree: &mut DataTree) -> Result<(), NorthError> {
        let guard = self
            .nano_engine
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(engine) = guard.as_ref() else {
            return Ok(());
        };
        engine
            .write_operational_state(tree)
            .map_err(|e| NorthError::Service(Box::new(e)))
    }

    async fn compute_nano_service_batch(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
    ) -> Result<nos_north::commands::ServiceProject, NorthError> {
        let (text, empty, _) = self
            .preview_mixed_commit(requests, server_config_override, server_schema, &[])
            .await?;
        Ok(nos_north::commands::ServiceProject {
            text,
            fingerprint: None,
            empty,
            memory_modified: !requests.is_empty(),
        })
    }

    async fn nano_request_instance(
        &self,
        request: &nos_north::commands::ServiceRequest,
        schema: &Arc<YangContext>,
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
    ) -> Result<(IdInstance, DataTree, bool, Option<String>), NorthError> {
        match request {
            nos_north::commands::ServiceRequest::Create { data_xml, .. }
            | nos_north::commands::ServiceRequest::Modify { data_xml, .. } => {
                let mut data = self
                    .load_service_data(data_xml, schema)
                    .map_err(|e| NorthError::Service(Box::new(e)))?;
                let path = nano_instance_path(&data).ok_or_else(|| NorthError::Usage {
                    message: "the XML contains no nano-service instance".to_owned(),
                })?;
                let instance_xml = nos_data::codec_xml::encoder_xml(
                    &data.extract(std::slice::from_ref(&path)),
                    &nos_data::codec_xml::EncodingOptions::default(),
                );
                self.merge_server_and_inventory_data(
                    &mut data,
                    server_config_override,
                    server_schema,
                )
                .await?;
                Ok((
                    IdInstance::from_path(&path),
                    data,
                    false,
                    Some(instance_xml),
                ))
            }
            nos_north::commands::ServiceRequest::Delete { point, key }
            | nos_north::commands::ServiceRequest::Redeploy { point, key } => {
                let is_delete =
                    matches!(request, nos_north::commands::ServiceRequest::Delete { .. });
                let mut data = DataTree::new(Arc::clone(schema));
                let instance = self
                    .with_nano_engine(|engine| {
                        engine.active_instances().into_iter().find(|id| {
                            id.path()
                                .ok()
                                .is_some_and(|p| instance_key_matches(&p, key))
                        })
                    })
                    .flatten()
                    .ok_or_else(|| NorthError::Usage {
                        message: format!("unknown nano-service instance '{key}' for {point}"),
                    })?;
                if !is_delete {
                    let data_key = format!("{DATA_ANNEX_PREFIX}{}", instance.text());
                    if let Some(bytes) = self
                        .store
                        .read_annex(&data_key)
                        .map_err(|e| NorthError::Storage(Box::new(e)))?
                        && let Ok(xml) = String::from_utf8(bytes)
                    {
                        data = self
                            .load_service_data(&xml, schema)
                            .map_err(|e| NorthError::Service(Box::new(e)))?;
                    }
                }
                self.merge_server_and_inventory_data(
                    &mut data,
                    server_config_override,
                    server_schema,
                )
                .await?;
                let instance_xml = if is_delete {
                    None
                } else {
                    instance.path().ok().map(|p| {
                        nos_data::codec_xml::encoder_xml(
                            &data.extract(std::slice::from_ref(&p)),
                            &nos_data::codec_xml::EncodingOptions::default(),
                        )
                    })
                };
                Ok((instance, data, is_delete, instance_xml))
            }
        }
    }

    /// Registers an external callback provided by the J6 Python bridge in the service registry.
    pub fn record_external_callback(
        &self,
        point: &str,
        callback: Arc<dyn nos_services::servicepoint::ExternalServiceCallback>,
    ) -> Result<()> {
        let callback: Arc<dyn nos_services::servicepoint::ExternalServiceCallback> =
            Arc::new(CallbackTraceAdapter(callback));
        self.services_registry
            .record_external_callback(point, callback)
            .map_err(|error| anyhow::anyhow!("registration of service point {point}: {error}"))
    }

    /// Opens the NOS store in the configured data directory.
    ///
    /// Input: `configuration`, the resolved server paths.
    /// Output: the [`Server`] instance ready to run commands.
    /// Errors: data directory creation, redb store opening, profile reading
    /// or schema cache initialization impossible.
    ///
    /// ```no_run
    /// use std::path::PathBuf;
    /// use nos_server::assembly::Server;
    /// use nos_server::config::Configuration;
    ///
    /// let config = Configuration {
    ///     data: PathBuf::from("/tmp/nos-donnees"),
    ///     cache_schemas: PathBuf::from("/tmp/nos-schemas"),
    ///     profiles: PathBuf::from("./profils"),
    ///     ..Configuration::default()
    /// };
    /// let Ok(_server) = Server::open(&config) else { return; };
    /// ```
    pub fn open(configuration: &Configuration) -> Result<Self> {
        Self::open_with_admission(configuration, true)
    }

    /// Opens the server applying the community profile admission policy.
    pub fn open_with_admission(
        configuration: &Configuration,
        admit_community_profiles: bool,
    ) -> Result<Self> {
        let registry_path = configuration.profiles.join("registre.yaml");
        let support_levels = if registry_path.is_file() {
            crate::config::load_profile_registry_levels(&registry_path)?
        } else {
            std::collections::BTreeMap::new()
        };
        Self::open_with_registry(configuration, admit_community_profiles, &support_levels)
    }

    /// Opens the server with the admission policy and the levels read from a J5 registry.
    pub fn open_with_registry(
        configuration: &Configuration,
        admit_community_profiles: bool,
        support_levels: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self> {
        Self::open_with_j7(
            configuration,
            admit_community_profiles,
            support_levels,
            &crate::operations_j7::SettingsJ7::default(),
        )
    }

    /// Opens the server with the J7 settings of the `audit`, `alarms` and `rules` sections.
    pub fn open_with_j7(
        configuration: &Configuration,
        admit_community_profiles: bool,
        support_levels: &std::collections::BTreeMap<String, String>,
        j7: &crate::operations_j7::SettingsJ7,
    ) -> Result<Self> {
        std::fs::create_dir_all(&configuration.data)
            .with_context(|| format!("creating data directory {}", configuration.data.display()))?;
        let store = Arc::new(
            Store::open(
                &configuration.data.join("store.redb"),
                StoreOptions::default(),
            )
            .with_context(|| format!("opening store in {}", configuration.data.display()))?,
        );
        let audit_log = Arc::new(
            nos_store::audit::AuditLog::open(Arc::clone(&store), j7.audit.clone())
                .context("opening J7 audit log")?,
        );
        let table_alarms = Arc::new(
            nos_devices::alarms::AlarmTable::open(Arc::clone(&store), j7.alarms)
                .map_err(|_| anyhow::anyhow!("cannot open the J7 alarm table"))?,
        );
        let loaded_profiles = inspect_server_profiles_with_levels(
            &configuration.profiles,
            admit_community_profiles,
            support_levels,
        )?;
        let profiles = loaded_profiles.registry;
        let rejected_profiles = loaded_profiles.rejected;
        let cache = CacheSchemas::new(configuration.cache_schemas.clone())
            .context("initializing the model cache")?;
        let services_registry = Arc::new(ServicePointRegistry::new());
        services_registry.set_properties_source(Arc::new(StoredProperties(Arc::clone(&store))));
        let schemas_services = Arc::new(SchemaServices::default());
        let devices = Inventory::on(&store)
            .list_entries()
            .context("reading inventory at startup")?;
        let mut service_profiles = schemas_services
            .profiles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for device in devices {
            service_profiles.insert(device.id.to_string(), device.profile);
        }
        drop(service_profiles);
        let nano_callbacks = Arc::new(nos_services::nano::NanoCallbackRegistry::new());
        let mut packages = if configuration.packages.is_some() || configuration.substitute.is_some()
        {
            load_services_with_nano(
                configuration,
                &services_registry,
                &nano_callbacks,
                &schemas_services,
            )?
        } else {
            Vec::new()
        };
        for extra_folder in &configuration.package_paths {
            if configuration.packages.as_ref() != Some(extra_folder) && extra_folder.is_dir() {
                let extra_cfg = Configuration {
                    packages: Some(extra_folder.clone()),
                    yang_file_max_mib: configuration.yang_file_max_mib,
                    ..Configuration::default()
                };
                packages.extend(load_services_with_nano(
                    &extra_cfg,
                    &services_registry,
                    &nano_callbacks,
                    &schemas_services,
                )?);
            }
        }
        let nano_engine = build_nano_engine(&schemas_services, &nano_callbacks);
        let adapters = configuration
            .adapters
            .as_ref()
            .map(|section| {
                AdaptersRuntime::open(section, Arc::clone(&store), Arc::clone(&table_alarms))
            })
            .transpose()?;
        Ok(Self {
            data: configuration.data.clone(),
            store,
            audit_log,
            table_alarms,
            rules: j7.rules.clone().map(crate::operations_j7::rule_registry),
            rule_permissions: std::sync::OnceLock::new(),
            adapters,
            profiles: std::sync::RwLock::new(profiles),
            rejected_profiles: std::sync::RwLock::new(rejected_profiles),
            profiles_dir: configuration.profiles.clone(),
            admit_community_profiles,
            support_levels: support_levels.clone(),
            local_models_roots: configuration.local_models_roots.clone(),
            yang_file_max_mib: configuration.yang_file_max_mib,
            compiled_schemas: onboarding::CompiledSchemaCache::default(),
            master_key_override: Mutex::new(None),
            cache_schemas_dir: configuration.cache_schemas.clone(),
            cache,
            schemas: Mutex::new(SchemasState::default()),
            locks: LockManager::new(),
            settings: TransactionSettings {
                prepare_timeout: configuration.transactions.prepare_timeout,
                decision_timeout: configuration.transactions.decision_timeout,
                confirmation_timeout: configuration.transactions.confirmation_timeout,
                parallelism: configuration.transactions.parallelism,
                lock_timeout: Some(configuration.transactions.lock_timeout),
                ..TransactionSettings::default()
            },
            transactions: Mutex::new(HashMap::new()),
            return_prepared: Mutex::new(None),
            services_registry,
            nano_callbacks,
            nano_engine: Mutex::new(nano_engine),
            nano_post_action_executor: Mutex::new(None),
            nano_reactive_in_progress: std::sync::atomic::AtomicBool::new(false),
            packages,
            schemas_services,
            memory_services: Mutex::new(None),
            server_candidate_data: Mutex::new(None),
            loader_j6: Mutex::new(None),
            bridge_j6: Mutex::new(None),
            kicker_schema: Mutex::new(None),
            operational_data: Mutex::new(None),
            operational_deleted: Mutex::new(Vec::new()),
            operational_write_lock: tokio::sync::Mutex::new(()),
            resource_rpc_lock: tokio::sync::Mutex::new(()),
            lsa_top: Mutex::new(None),
            lsa_dirty: Mutex::new(BTreeMap::new()),
            cluster_node: Mutex::new(None),
            synced_users: Mutex::new(None),
            synced_auth: Mutex::new(None),
            git_export_notify: Arc::new(tokio::sync::Notify::new()),
            pre_southbound_write_hook: Mutex::new(None),
        })
    }

    /// Returns the post-commit wakeup notifier for the asynchronous Git exporter.
    pub fn git_export_notifier(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.git_export_notify)
    }

    /// Attaches the local Raft node to this server so southbound NETCONF connectors and replicated
    /// user mutations enforce leader lease and term fencing.
    pub fn attach_cluster_node(&self, node: Arc<crate::cluster::ClusterNode>) {
        *self
            .cluster_node
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(node);
    }

    /// Returns the attached Raft cluster node, if configured.
    pub fn cluster_node(&self) -> Option<Arc<crate::cluster::ClusterNode>> {
        self.cluster_node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Attaches the live [`nos_north::users::UserBase`] and [`nos_north::users::LocalAuthenticator`]
    /// so replicated commits immediately refresh authentication state.
    pub fn attach_user_authenticator(
        &self,
        base: Arc<std::sync::RwLock<nos_north::users::UserBase>>,
        auth: Arc<nos_north::users::LocalAuthenticator>,
    ) {
        *self
            .synced_users
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(base);
        *self
            .synced_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(auth);
    }

    /// Installs or clears a deterministic callback fired right before each mutating southbound RPC.
    pub fn set_pre_southbound_write_hook(
        &self,
        hook: Option<crate::cluster::PreSouthboundWriteHook>,
    ) {
        *self
            .pre_southbound_write_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Wraps a southbound [`NetconfConnector`] with the active Raft leader fencing token (`term` +
    /// quorum lease) when running inside a cluster.
    pub fn fenced_connector(
        &self,
        inner: NetconfConnector,
    ) -> Result<crate::cluster::FencedNetconfConnector<NetconfConnector>, NorthError> {
        let hook = self
            .pre_southbound_write_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(node) = self.cluster_node() {
            let token = node.token().map_err(adapt_cluster_error)?;
            Ok(
                crate::cluster::FencedNetconfConnector::fenced(inner, node, token.term)
                    .with_pre_write_hook(hook),
            )
        } else {
            Ok(crate::cluster::FencedNetconfConnector::unfenced(inner).with_pre_write_hook(hook))
        }
    }

    /// Replicates a device YANG schema bundle (`"schemas/bundle/<fingerprint>"`) through Raft when
    /// running in a cluster so followers and joining nodes can decode commits and compile plans
    /// without contacting the device over `<get-schema>`.
    fn replicate_schema_bundle_if_needed(
        &self,
        schema: &Arc<YangContext>,
        author: &str,
    ) -> Result<(), NorthError> {
        if self.cluster_node().is_none() {
            return Ok(());
        }
        let fp = schema.fingerprint();
        let annex_key = format!("{SCHEMA_BUNDLE_ANNEX_PREFIX}{fp}");
        if self
            .store
            .read_annex(&annex_key)
            .map_err(|e| NorthError::Storage(Box::new(e)))?
            .is_some()
        {
            return Ok(());
        }
        let module_names: BTreeSet<String> = schema
            .modules_ref()
            .iter()
            .map(|m| m.name.clone())
            .collect();
        let mut primary = Vec::new();
        let mut extras = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&self.cache_schemas_dir) {
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                if !(fname.ends_with(".yang") || fname.ends_with(".yin")) {
                    continue;
                }
                let Ok(content) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let stem = fname.split(['@', '.']).next().unwrap_or("");
                if module_names.contains(stem) {
                    primary.push((fname, content));
                } else {
                    extras.push((fname, content));
                }
            }
        }
        let mut total_bytes: usize = primary
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        for (fname, content) in extras {
            let added = fname.len().saturating_add(content.len());
            if total_bytes.saturating_add(added) > 3 * 1024 * 1024 {
                break;
            }
            total_bytes = total_bytes.saturating_add(added);
            primary.push((fname, content));
        }
        let bundle = ReplicatedSchemaBundle {
            xml_library: schema.xml_library(),
            modules: primary,
        };
        let payload = yaml_serde::to_string(&bundle)
            .map_err(|e| NorthError::Usage {
                message: format!("cannot serialize schema bundle: {e}"),
            })?
            .into_bytes();
        let mut tx = self
            .store
            .writing()
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        tx.add(nos_store::engine::DeviceChange::Annex {
            key: annex_key,
            bytes: Some(payload),
        })
        .map_err(|e| NorthError::Storage(Box::new(e)))?;
        tx.validate(author.to_owned(), format!("schemas: replicate {fp}"), now())
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        Ok(())
    }

    fn hydrate_schema_bundle_bytes(
        &self,
        fp_hint: Option<&SchemaFingerprint>,
        raw: &[u8],
    ) -> Option<Arc<YangContext>> {
        let bundle: ReplicatedSchemaBundle = yaml_serde::from_slice(raw).ok()?;
        std::fs::create_dir_all(&self.cache_schemas_dir).ok()?;
        for (fname, content) in &bundle.modules {
            if fname.is_empty()
                || fname.len() > 255
                || fname.contains(['/', '\\', '\0'])
                || fname.contains("..")
                || !(fname.ends_with(".yang") || fname.ends_with(".yin"))
            {
                continue;
            }
            let dst = self.cache_schemas_dir.join(fname);
            if !dst.is_file() {
                write_atomic(&dst, content.as_bytes());
            }
        }
        let set =
            ModuleSet::from_library_xml(bundle.xml_library.as_bytes(), "ietf-datastores:running")
                .ok()?;
        let compile = ContextBuilder::from_set(&set, &self.cache)
            .ok()?
            .compile()
            .ok()?;
        let ctx = Arc::new(compile);
        let actual_fp = ctx.fingerprint();
        if std::fs::create_dir_all(self.folder_libraries()).is_ok() {
            let fp_path = self.schema_fingerprint_path(&actual_fp);
            if !fp_path.is_file() {
                write_atomic(&fp_path, bundle.xml_library.as_bytes());
            }
        }
        let canonical = {
            let mut state = self.lock_schemas();
            Arc::clone(
                state
                    .by_fingerprint
                    .entry(actual_fp)
                    .or_insert_with(|| Arc::clone(&ctx)),
            )
        };
        if fp_hint.is_none_or(|expected| *expected == actual_fp) {
            Some(canonical)
        } else {
            None
        }
    }

    fn hydrate_schema_from_store(
        &self,
        fingerprint: &SchemaFingerprint,
    ) -> Option<Arc<YangContext>> {
        let annex_key = format!("{SCHEMA_BUNDLE_ANNEX_PREFIX}{fingerprint}");
        let raw = self.store.read_annex(&annex_key).ok().flatten()?;
        self.hydrate_schema_bundle_bytes(Some(fingerprint), &raw)
    }

    fn hydrate_all_schema_bundles_from_store(&self) {
        let Ok(keys) = self.store.annex_keys(SCHEMA_BUNDLE_ANNEX_PREFIX) else {
            return;
        };
        for key in keys {
            if let Ok(Some(raw)) = self.store.read_annex(&key) {
                let _ = self.hydrate_schema_bundle_bytes(None, &raw);
            }
        }
    }

    /// Reloads all in-memory caches derived from replicated store annexes (`ServiceMemory`,
    /// `Inventory` device profiles/NED schemas, server candidate cache, and `"aaa/users_v1"`).
    pub fn reload_replicated_state(&self) {
        *self
            .memory_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .server_candidate_data
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.hydrate_all_schema_bundles_from_store();
        let inventory = Inventory::on(&self.store);
        if let Ok(devices) = inventory.list_entries() {
            let live_names: BTreeSet<String> = devices.iter().map(|d| d.id.to_string()).collect();
            {
                let mut profiles = self
                    .schemas_services
                    .profiles
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                profiles.retain(|name, _| live_names.contains(name));
                for device in &devices {
                    profiles.insert(device.id.to_string(), device.profile.clone());
                }
            }
            {
                let mut ned_ids = self
                    .schemas_services
                    .ned_ids
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                ned_ids.retain(|name, _| live_names.contains(name));
                for device in &devices {
                    if let Ok(Some(ned_id)) = inventory.ned_id(&device.id) {
                        ned_ids.insert(device.id.to_string(), ned_id);
                    } else {
                        ned_ids.remove(device.id.as_str());
                    }
                }
            }
            {
                self.schemas_services
                    .by_device
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .retain(|name, _| live_names.contains(name));
            }
            let profiles_guard = self.profiles.read().unwrap_or_else(PoisonError::into_inner);
            for device in &devices {
                if let Some(profile) = profiles_guard.obtain(&device.profile) {
                    let _ = self.obtain_or_rebuild_schema(device, profile);
                }
            }
        }
        let synced_auth = self
            .synced_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(auth) = synced_auth {
            let _ = auth.invalidate_and_reload();
        } else {
            let users_path = self.data.join("utilisateurs.json");
            let _ = crate::users_sync::sync_users_at_boot(&self.store, &users_path);
        }
    }

    /// Attaches the LSA wiring of a top node. Services, `device` commands and the queue of the
    /// gates go through it from then on; without it nothing changes.
    pub fn attach_lsa_top(&self, top: Arc<crate::lsa_wiring::TopWiring>) {
        *self.lsa_top.lock().unwrap_or_else(PoisonError::into_inner) = Some(top);
    }

    /// Detaches the LSA wiring (shutdown): it holds this server as its inventory source, so the
    /// link is cut to let the server be dropped.
    pub fn detach_lsa_top(&self) -> Option<Arc<crate::lsa_wiring::TopWiring>> {
        self.lsa_top
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// The LSA wiring of a top node, if the server plays that role.
    pub fn lsa_top(&self) -> Option<Arc<crate::lsa_wiring::TopWiring>> {
        self.lsa_top
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Everything the cross-stage synchronization needs about a lower node mounted as `device`:
    /// the schema of its service models (loaded from the node when it is not known yet), the read
    /// filter of its profile and the comparison mode. `locked` comes from the queue.
    async fn lsa_sync_target(
        &self,
        node: &nos_devices::lsa::LowerNodeId,
        device: &DeviceId,
        locked: bool,
        author: &str,
    ) -> Result<nos_devices::lsa_sync::LowerSyncTarget, NorthError> {
        let (record, ref profile) = self
            .device_and_profile(device)
            .map_err(NorthError::Device)?;
        let schema = match self.obtain_or_rebuild_schema(&record, profile) {
            Ok(schema) => schema,
            Err(error) if matches!(*error, DeviceError::UnknownCapabilities { .. }) => {
                // First contact: the capabilities of the node are learned before anything is read.
                self.load_models_internal(device, author).await?
            }
            Err(error) => return Err(NorthError::Device(error)),
        };
        let (record, ref profile) = self
            .device_and_profile(device)
            .map_err(NorthError::Device)?;
        if record.capabilities.is_empty()
            && self
                .ned_schema_for_device(&record)
                .map_err(NorthError::Device)?
                .is_some()
        {
            let target = self.resolve_device_ssh_target(&record, Some(author))?;
            let connector = NetconfConnector::per_profile(
                self.profile_for_device(&record, profile)
                    .map_err(NorthError::Device)?,
            );
            let session = connector.open(&target, None).await.map_err(|e| {
                NorthError::Device(Box::new(DeviceError::from_connection(record.id.clone(), e)))
            })?;
            let capabilities = session.capabilities().all_of_them.clone();
            if let Err(error) = session.close().await {
                tracing::warn!(device = %record.id, error = %error, "failed to close NETCONF session");
            }
            Inventory::on(&self.store)
                .memorize_capabilities(device, &capabilities, author, now())
                .map_err(|error| NorthError::Device(Box::new(error)))?;
        }
        let (record, ref profile) = self
            .device_and_profile(device)
            .map_err(NorthError::Device)?;
        let settings = record
            .offline_settings(profile)
            .map_err(|e| NorthError::Device(Box::new(e)))?;
        let mut settings = settings;
        if profile.name == nos_connect::profile::NED_ID_DEFAULT_PROFILE {
            settings.read_filters = Self::ned_config_read_filters(&schema, &record.capabilities);
        }
        let filter = nos_devices::sync::build_filter(device, &settings)
            .map_err(|e| NorthError::Device(Box::new(e)))?;
        let service_filter_xml = match filter {
            nos_connect::netconf_client::Filter::Subtree(bytes) => String::from_utf8(bytes)
                .map_err(|_| NorthError::Usage {
                    message: "the profile read filter is not UTF-8".to_owned(),
                })?,
            nos_connect::netconf_client::Filter::XPath(_) => {
                return Err(NorthError::Usage {
                    message: "an XPath filter does not suit LSA synchronization".to_owned(),
                });
            }
        };
        Ok(nos_devices::lsa_sync::LowerSyncTarget {
            lower_node: node.clone(),
            device_id: device.clone(),
            schema,
            service_filter_xml,
            default_mode: settings.defaults_mode,
            locked,
        })
    }

    /// Resolves unfinished transactions before the J4 gates are opened.
    pub async fn resume_at_startup(&self) -> Result<nos_txn::transaction::ResumptionReport> {
        self.resume_transactions("systeme", false)
            .await
            .map_err(|e| anyhow::anyhow!("resuming unfinished transactions at startup : {e}"))
    }

    /// Reloads replicated caches and resolves unfinished transactions upon becoming Raft leader,
    /// retrying briefly when an evicted leader's closing NETCONF session momentarily holds a
    /// device datastore lock.
    pub async fn conclude_leader_intentions(
        &self,
    ) -> Result<nos_txn::transaction::ResumptionReport> {
        self.reload_replicated_state();
        for attempt in 0_u8..10 {
            let report = self.resume_at_startup().await?;
            let has_transient_unresolved = report.manual_changes.is_empty()
                && report.transactions.iter().any(|tx| {
                    tx.devices.iter().any(|(_, issue)| {
                        *issue == nos_txn::transaction::IssueResumption::ToResolve
                    })
                });
            if !has_transient_unresolved || attempt == 9 {
                return Ok(report);
            }
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        }
        self.resume_at_startup().await
    }

    /// The audit log of the server.
    pub fn audit_log(&self) -> &nos_store::audit::AuditLog {
        &self.audit_log
    }

    /// Shared handle to the server audit log.
    pub fn shared_audit_log(&self) -> Arc<nos_store::audit::AuditLog> {
        Arc::clone(&self.audit_log)
    }

    /// Active security rule set (empty when no `rules:` section is configured).
    pub fn shared_rule_set(&self) -> Arc<nos_txn::rules::RuleSet> {
        self.rules.as_ref().map_or_else(
            || Arc::new(nos_txn::rules::RuleSet::empty()),
            |r| r.active(),
        )
    }

    /// Installed permission control for rule waivers and proposal validation, if any.
    pub fn shared_rule_permissions(&self) -> Option<Arc<dyn nos_txn::rules::PermissionControl>> {
        self.rule_permissions.get().cloned()
    }

    /// Transaction lock manager of the server.
    pub fn transaction_locks(&self) -> &LockManager {
        &self.locks
    }

    /// Transaction timeout and retry settings of the server.
    pub fn transaction_settings(&self) -> &TransactionSettings {
        &self.settings
    }

    /// The alarm table of the server.
    pub fn alarm_table(&self) -> &Arc<nos_devices::alarms::AlarmTable> {
        &self.table_alarms
    }

    /// Installs the rights of the committing user for the security rules (exemption rights).
    /// Without it nobody holds a right. Set once; a second call is ignored.
    pub fn set_rule_permissions(&self, rights: Arc<dyn nos_txn::rules::PermissionControl>) {
        let _ = self.rule_permissions.set(rights);
    }

    /// Whether security rules are checked before applications.
    pub fn rules_active(&self) -> bool {
        self.rules.is_some()
    }

    /// Last commit of the store, for the Git export.
    pub fn last_commit_number(&self) -> Result<Option<CommitNumber>, nos_store::errors::GitError> {
        self.store
            .last_commit()
            .map_err(|_| nos_store::errors::GitError::Source {
                message: "the store cannot be read".to_owned(),
            })
    }

    /// What a store commit gives to the Git export: the device configurations it touched, as
    /// they are right after it. Service instances are not exported.
    pub fn git_snapshot(
        &self,
        number: CommitNumber,
    ) -> Result<
        (
            nos_store::git_export::SnapshotConfig,
            nos_store::audit::ActorIdentity,
            String,
        ),
        nos_store::errors::GitError,
    > {
        let source_error = |message: &str| nos_store::errors::GitError::Source {
            message: message.to_owned(),
        };
        let detail = self
            .store
            .detail_commit(number, self)
            .map_err(|_| source_error("the commit cannot be read"))?
            .ok_or_else(|| source_error("the commit does not exist"))?;
        let mut tree = nos_store::git_export::ConfigTree::default();
        for id in &detail.summary.devices {
            let record = Inventory::on(&self.store)
                .obtain(id)
                .map_err(|_| source_error("the inventory cannot be read"))?;
            let Some(record) = record else {
                tree.devices.insert(id.clone(), None);
                continue;
            };
            let profile = self
                .profiles
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .obtain(&record.profile)
                .cloned()
                .ok_or_else(|| source_error("a device profile is unknown"))?;
            let schema = match self.obtain_or_rebuild_schema(&record, &profile) {
                Ok(schema) => schema,
                // No model learned yet: the device has no configuration to export.
                Err(error) if matches!(*error, DeviceError::UnknownCapabilities { .. }) => {
                    continue;
                }
                Err(_) => return Err(source_error("a device schema cannot be rebuilt")),
            };
            let configuration = self
                .store
                .read_version(id, number, &schema)
                .map_err(|_| source_error("a device configuration cannot be read"))?;
            tree.devices.insert(id.clone(), configuration);
        }
        self.git_service_instances(number, &mut tree)?;
        let actor = crate::operations_j7::actor_for_author(&detail.summary.author)
            .ok_or_else(|| source_error("the commit author is not usable"))?;
        let message = if detail.summary.message.is_empty() {
            "nos commit".to_owned()
        } else {
            detail.summary.message.clone()
        };
        Ok((
            nos_store::git_export::SnapshotConfig {
                commit: number,
                timestamp: detail.summary.timestamp,
                transaction: None,
                trace: None,
                tree,
            },
            actor,
            message,
        ))
    }

    /// Adds the service instances to a Git export snapshot: the data of each instance written by
    /// commit `number` (decoded with the schema of its service point), and the set of all the
    /// instances that exist, so the export drops the file of a deleted one. An instance whose
    /// service schema is not loaded is only listed as present (its file is kept as it is).
    fn git_service_instances(
        &self,
        number: CommitNumber,
        tree: &mut nos_store::git_export::ConfigTree,
    ) -> Result<(), nos_store::errors::GitError> {
        use nos_store::git_export::IdService;
        let source_error = |message: &str| nos_store::errors::GitError::Source {
            message: message.to_owned(),
        };
        let keys = self
            .store
            .annex_keys(DATA_ANNEX_PREFIX)
            .map_err(|_| source_error("the service data cannot be listed"))?;
        let mut present = std::collections::BTreeSet::new();
        for key in keys {
            let Some(text) = key.strip_prefix(DATA_ANNEX_PREFIX) else {
                continue;
            };
            let Ok(path) = nos_data::path::DataPath::parse(text) else {
                continue;
            };
            let Some(point) = self.point_instance(&IdInstance::from_path(&path)) else {
                continue;
            };
            let Some(schema) = self.schema_service(&point) else {
                continue;
            };
            let service_step = path.steps().iter().enumerate().find_map(|(end, step)| {
                let schema_path = nos_data::path::DataPath::from_steps(
                    path.steps()[..=end]
                        .iter()
                        .map(|step| {
                            nos_data::path::Step::new_value(
                                step.module.as_deref(),
                                &step.name,
                                nos_data::path::Predicate::NoneValue,
                            )
                        })
                        .collect(),
                );
                schema
                    .node(&schema_path.to_string())
                    .ok()
                    .and_then(|node| node.service_point())
                    .filter(|candidate| candidate == &point)
                    .map(|_| step)
            });
            let Some(step) = service_step else {
                continue;
            };
            let instance = match &step.predicate {
                nos_data::path::Predicate::Keys(keys) if !keys.is_empty() => keys
                    .iter()
                    .map(|(_, value)| value.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                _ => text.to_owned(),
            };
            let id = IdService {
                type_service: step.name.clone(),
                instance,
            };
            present.insert(id.clone());
            let version = self
                .store
                .commit_number_annex(&key)
                .map_err(|_| source_error("a service data version cannot be read"))?;
            if version.is_some_and(|v| v > number) {
                continue;
            }
            let Some(bytes) = self
                .store
                .read_annex(&key)
                .map_err(|_| source_error("a service data annex cannot be read"))?
            else {
                continue;
            };
            let (Ok(xml), Some(point)) = (
                String::from_utf8(bytes),
                self.point_instance(&IdInstance::from_path(&path)),
            ) else {
                continue;
            };
            let Some(schema) = self.schema_service(&point) else {
                continue;
            };
            match self.load_service_data(&xml, &schema) {
                Ok(data) => {
                    tree.services.insert(id, Some(data));
                }
                Err(error) => {
                    tracing::warn!(%error, "a service instance cannot be decoded for the Git export");
                }
            }
        }
        tree.services_present = Some(present);
        Ok(())
    }

    /// Rule registry and evaluation context for the application of `plan`, when rules are in
    /// force. Every device of the plan receives its stored base configuration, contact IP and
    /// profile family so `$management`, vendor patterns and mass-deletion percentages resolve.
    fn with_security_rules<'a, C: nos_connect::netconf_client::Connector>(
        &'a self,
        context: TransactionContext<'a, C>,
        actor: &'a nos_store::audit::ActorIdentity,
        plan: &nos_txn::transaction::PlanTransaction,
    ) -> TransactionContext<'a, C> {
        let Some(registry) = self.rules.as_ref() else {
            return context;
        };
        let inventory = Inventory::on(&self.store);
        let devices = plan
            .devices
            .iter()
            .map(|device| {
                let id = &device.plan.device;
                let mut dev_ctx = nos_txn::rules::DeviceContext::default();
                if let Ok(Some(record)) = inventory.obtain(id) {
                    dev_ctx.contact_address = record.host.parse::<std::net::IpAddr>().ok();
                    if let Some(profile) = self
                        .profiles
                        .read()
                        .unwrap_or_else(PoisonError::into_inner)
                        .obtain(&record.profile)
                    {
                        dev_ctx.family = profile.family.clone();
                    }
                }
                if let Ok(Some(stored)) = self.store.read_config(id, device.plan.desired.schema()) {
                    dev_ctx.base_size = stored.tree.size();
                    dev_ctx.config_base = Some(stored.tree);
                }
                (id.clone(), dev_ctx)
            })
            .collect();
        context.with_rules(
            Arc::clone(registry),
            nos_txn::rules::RuleContext {
                actor: Some(actor),
                permissions: self.rule_permissions.get().map(|rights| &**rights),
                mode: nos_txn::rules::DeploymentMode::CommitDirect,
                devices,
            },
        )
    }

    /// Persists the pending changes of the J7 alarm table.
    pub fn persist_alarms_j7(&self) -> Result<usize> {
        if let Some(node) = self.cluster_node()
            && (!node.is_ready_for_writes() || node.status().read_only)
        {
            return Ok(0);
        }
        self.table_alarms
            .persist()
            .map_err(|_| anyhow::anyhow!("cannot persist the alarm table"))
    }

    fn lock_schemas(&self) -> MutexGuard<'_, SchemasState> {
        self.schemas.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn folder_libraries(&self) -> PathBuf {
        self.data.join("schemas")
    }

    fn schema_device_path(&self, id: &DeviceId) -> PathBuf {
        self.folder_libraries().join(format!("{id}.xml"))
    }

    fn schema_fingerprint_path(&self, fingerprint: &SchemaFingerprint) -> PathBuf {
        self.folder_libraries().join(format!("{fingerprint}.xml"))
    }

    fn record_schema(
        &self,
        id: &DeviceId,
        capabilities: Vec<String>,
        schema: Arc<YangContext>,
    ) -> Arc<YangContext> {
        let fingerprint = schema.fingerprint();
        let canonical_form = {
            let mut state = self.lock_schemas();
            let ctx = Arc::clone(
                state
                    .by_fingerprint
                    .entry(fingerprint)
                    .or_insert_with(|| Arc::clone(&schema)),
            );
            state
                .by_device
                .insert(id.clone(), (capabilities.clone(), Arc::clone(&ctx)));
            ctx
        };
        self.publish_service_schema(id, &canonical_form);

        let folder = self.folder_libraries();
        match std::fs::create_dir_all(&folder) {
            Ok(()) => {
                let xml = canonical_form.xml_library();
                let device_content = encode_device_schema(&capabilities, &xml);
                write_atomic(&self.schema_device_path(id), device_content.as_bytes());
                write_atomic(&self.schema_fingerprint_path(&fingerprint), xml.as_bytes());
            }
            Err(e) => {
                tracing::warn!(
                    folder = %folder.display(),
                    error = %e,
                    "failed to create the schema library directory"
                );
            }
        }

        canonical_form
    }

    fn publish_service_schema(&self, id: &DeviceId, schema: &Arc<YangContext>) {
        self.schemas_services
            .by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.to_string(), Arc::clone(schema));
        match Inventory::on(&self.store).obtain(id) {
            Ok(Some(device)) => {
                self.schemas_services
                    .profiles
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(id.to_string(), device.profile);
                let mut ned_ids = self
                    .schemas_services
                    .ned_ids
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                match Inventory::on(&self.store).ned_id(id) {
                    Ok(Some(ned_id)) => {
                        ned_ids.insert(id.to_string(), ned_id);
                    }
                    Ok(None) | Err(_) => {
                        ned_ids.remove(id.as_str());
                    }
                }
            }
            Ok(None) => {
                tracing::error!(device = %id, "device missing when registering the service schema")
            }
            Err(error) => {
                tracing::error!(device = %id, error = %error, "cannot read the device when registering the service schema")
            }
        }
    }

    fn set_service_ned_id(&self, id: &DeviceId, ned_id: Option<&str>) {
        let mut identities = self
            .schemas_services
            .ned_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match ned_id {
            Some(value) => {
                identities.insert(id.to_string(), value.to_owned());
            }
            None => {
                identities.remove(id.as_str());
            }
        }
    }

    fn device_and_profile(
        &self,
        id: &DeviceId,
    ) -> Result<(Device, DeviceProfile), Box<DeviceError>> {
        let eq = Inventory::on(&self.store)
            .obtain(id)
            .map_err(Box::new)?
            .ok_or_else(|| Box::new(DeviceError::UnknownDevice { id: id.clone() }))?;
        let profiles_guard = self.profiles.read().unwrap_or_else(PoisonError::into_inner);
        let profile = profiles_guard.obtain(&eq.profile).cloned().ok_or_else(|| {
            Box::new(DeviceError::UnknownProfile {
                profile: eq.profile.clone(),
                known_items: profiles_guard
                    .names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            })
        })?;
        Ok((eq, profile))
    }

    fn obtain_or_rebuild_schema(
        &self,
        eq: &Device,
        profile: &DeviceProfile,
    ) -> Result<Arc<YangContext>, Box<DeviceError>> {
        if let Some(schema) = self.ned_schema_for_device(eq)? {
            self.warn_ned_schema_mismatch(eq, &schema, &eq.capabilities);
            self.publish_service_schema(&eq.id, &schema);
            return Ok(self.record_schema(&eq.id, eq.capabilities.clone(), schema));
        }
        if let Some(settings) = adapter_settings(profile) {
            // The models of an adapter device come from its package, not from a NETCONF hello.
            let adapter = self
                .adapter_of(eq, profile)?
                .ok_or_else(|| Box::new(DeviceError::UnknownDevice { id: eq.id.clone() }))?;
            let canonical = {
                let mut state = self.lock_schemas();
                Arc::clone(
                    state
                        .by_fingerprint
                        .entry(adapter.schema.fingerprint())
                        .or_insert_with(|| Arc::clone(&adapter.schema)),
                )
            };
            tracing::trace!(package = %settings.package, "models of an adapter device");
            self.publish_service_schema(&eq.id, &canonical);
            return Ok(canonical);
        }
        if profile.modules.source == ModelSource::LocalDir {
            return self.obtain_or_rebuild_local_dir_schema(eq, profile);
        }
        if eq.capabilities.is_empty() {
            self.lock_schemas().by_device.remove(&eq.id);
            return Err(Box::new(DeviceError::UnknownCapabilities {
                device: eq.id.clone(),
            }));
        }

        {
            let mut state = self.lock_schemas();
            if let Some((caps_mem, ctx)) = state.by_device.get(&eq.id) {
                if *caps_mem == eq.capabilities {
                    self.publish_service_schema(&eq.id, ctx);
                    return Ok(Arc::clone(ctx));
                }
                state.by_device.remove(&eq.id);
            }
        }

        let dev_path = self.schema_device_path(&eq.id);
        if let Ok(bytes) = std::fs::read(&dev_path)
            && let Some((caps_fichier, xml)) = decode_device_schema(&bytes)
            && caps_fichier == eq.capabilities
            && let Ok(set) = ModuleSet::from_library_xml(xml, "ietf-datastores:running")
        {
            let fp = set.fingerprint();
            let found = self.lock_schemas().by_fingerprint.get(&fp).cloned();
            if let Some(ctx) = found {
                self.lock_schemas()
                    .by_device
                    .insert(eq.id.clone(), (eq.capabilities.clone(), Arc::clone(&ctx)));
                self.publish_service_schema(&eq.id, &ctx);
                return Ok(ctx);
            }
            if let Ok(builder) = ContextBuilder::from_set(&set, &self.cache)
                && let Ok(compile) = builder.compile()
            {
                let ctx = Arc::new(compile);
                return Ok(self.record_schema(&eq.id, eq.capabilities.clone(), ctx));
            }
        }

        let mut set = ModuleSet::from_capabilities(&eq.capabilities).map_err(|source| {
            Box::new(DeviceError::Models {
                device: eq.id.clone(),
                source,
            })
        })?;

        if profile.modules.source == ModelSource::GetSchema {
            let mut additions = Vec::new();
            for name in &profile.modules.departure {
                let already_present = set
                    .entries()
                    .iter()
                    .any(|e| e.name == *name && e.conformance == Conformance::Implemented);
                if !already_present {
                    additions.push(ModuleEntry::new_value(name, None, Conformance::Implemented));
                }
            }
            if !additions.is_empty() {
                let complement = ModuleSet::from_entries(additions).map_err(|source| {
                    Box::new(DeviceError::Models {
                        device: eq.id.clone(),
                        source,
                    })
                })?;
                set.complete_with(&complement).map_err(|source| {
                    Box::new(DeviceError::Models {
                        device: eq.id.clone(),
                        source,
                    })
                })?;
            }
        }

        profile
            .apply_selection(&mut set)
            .map_err(|e| Box::new(DeviceError::from_connection(eq.id.clone(), e)))?;

        let fp = set.fingerprint();
        let found = self.lock_schemas().by_fingerprint.get(&fp).cloned();
        if let Some(ctx) = found {
            return Ok(self.record_schema(&eq.id, eq.capabilities.clone(), ctx));
        }
        if let Some(ctx) = self.hydrate_schema_from_store(&fp) {
            return Ok(self.record_schema(&eq.id, eq.capabilities.clone(), ctx));
        }
        self.hydrate_all_schema_bundles_from_store();

        let builder = ContextBuilder::from_set(&set, &self.cache).map_err(|source| {
            Box::new(DeviceError::Models {
                device: eq.id.clone(),
                source,
            })
        })?;
        let compile = builder.compile().map_err(|source| {
            Box::new(DeviceError::Models {
                device: eq.id.clone(),
                source,
            })
        })?;
        let ctx = Arc::new(compile);
        Ok(self.record_schema(&eq.id, eq.capabilities.clone(), ctx))
    }

    fn ned_schema_for_device(
        &self,
        device: &Device,
    ) -> Result<Option<Arc<YangContext>>, Box<DeviceError>> {
        let text = Inventory::on(&self.store)
            .ned_id(&device.id)
            .map_err(Box::new)?;
        let Some(text) = text else {
            return Ok(None);
        };
        let Some((namespace, name)) = text.rsplit_once(':') else {
            return Ok(None);
        };
        let identity = nos_compat::meta_package::NedIdentity::new(namespace, name);
        let loader = self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Ok(loader.and_then(|loader| loader.ned_schema(&identity)))
    }

    fn profile_for_device(
        &self,
        device: &Device,
        profile: &DeviceProfile,
    ) -> Result<DeviceProfile, Box<DeviceError>> {
        let mut profile = profile.clone();
        if profile.name == nos_connect::profile::NED_ID_DEFAULT_PROFILE
            && let Some(schema) = self.ned_schema_for_device(device)?
        {
            let filters = Self::ned_config_read_filters(&schema, &device.capabilities);
            if !filters.is_empty() {
                profile.read_filters = filters;
            }
        }
        Ok(profile)
    }

    fn ned_config_read_filters(schema: &YangContext, capabilities: &[String]) -> Vec<String> {
        let announced = announced_module_namespaces(capabilities);
        schema
            .roots()
            .into_iter()
            .filter(|root| {
                root.is_config()
                    && announced.contains(&(root.module(), root.namespace()))
                    && !matches!(
                        root.module(),
                        "tailf-common" | "tailf-ncs" | "tailf-ncs-ned" | "nos-ned-identity"
                    )
            })
            .map(|root| {
                let namespace = root
                    .namespace()
                    .replace('&', "&amp;")
                    .replace('"', "&quot;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                format!("<{} xmlns=\"{}\"/>", root.name(), namespace)
            })
            .collect()
    }

    fn warn_ned_schema_mismatch(
        &self,
        device: &Device,
        schema: &YangContext,
        capabilities: &[String],
    ) {
        let announced: BTreeSet<_> = announced_module_namespaces(capabilities)
            .into_iter()
            .map(|(name, _)| name.to_owned())
            .collect();
        if announced.is_empty() {
            return;
        }
        let expected: BTreeSet<_> = schema
            .modules()
            .into_iter()
            .filter(|module| module.implemented)
            .filter(|module| {
                !matches!(
                    module.name.as_str(),
                    "tailf-common" | "tailf-ncs" | "tailf-ncs-ned" | "nos-ned-identity"
                )
            })
            .map(|module| module.name)
            .collect();
        if announced != expected {
            let absent_from_driver: Vec<_> = announced.difference(&expected).cloned().collect();
            let absent_from_device: Vec<_> = expected.difference(&announced).cloned().collect();
            let mut details = Vec::new();
            if !absent_from_driver.is_empty() {
                details.push(format!(
                    "advertised by device but absent from driver: {}",
                    absent_from_driver.join(", ")
                ));
            }
            if !absent_from_device.is_empty() {
                details.push(format!(
                    "present in driver but absent from device: {}",
                    absent_from_device.join(", ")
                ));
            }
            let warning = details.join("; ");
            tracing::warn!(device = %device.id, %warning, "NETCONF NED module mismatch");
            self.lock_schemas()
                .ned_warnings
                .insert(device.id.clone(), warning);
        } else {
            self.lock_schemas().ned_warnings.remove(&device.id);
        }
    }

    async fn load_models_internal(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> Result<Arc<YangContext>, NorthError> {
        let (eq, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
        let ned_schema = self
            .ned_schema_for_device(&eq)
            .map_err(NorthError::Device)?;
        if adapter_settings(profile).is_some() {
            return self
                .obtain_or_rebuild_schema(&eq, profile)
                .map_err(NorthError::Device);
        }
        if profile.modules.source == ModelSource::LocalDir
            && profile
                .extensions
                .local_models
                .as_ref()
                .is_some_and(|lm| !lm.fallback_get_schema)
            && (eq.fingerprint_host.trim().is_empty()
                || eq.fingerprint_host == FINGERPRINT_TO_RECOVER)
        {
            let schema = self
                .load_models_from_local_dir::<<NetconfConnector as Connector>::Session>(
                    &eq.id,
                    profile,
                    None,
                    &eq.capabilities,
                )
                .await?;
            return Ok(self.record_schema(&eq.id, eq.capabilities.clone(), schema));
        }
        let target = self.resolve_device_ssh_target(&eq, Some(author))?;
        let connector = NetconfConnector::per_profile(
            self.profile_for_device(&eq, profile)
                .map_err(NorthError::Device)?,
        );
        let mut session = connector.open(&target, None).await.map_err(|e| {
            NorthError::Device(Box::new(DeviceError::from_connection(eq.id.clone(), e)))
        })?;

        let caps = session.capabilities().all_of_them.clone();
        let schema_existing = {
            let state = self.lock_schemas();
            state.by_device.get(&eq.id).and_then(|(caps_mem, ctx)| {
                (!caps_mem.is_empty() && *caps_mem == caps).then(|| Arc::clone(ctx))
            })
        };

        let res_schema = if let Some(schema) = ned_schema {
            Ok(schema)
        } else if let Some(ctx) = schema_existing {
            Ok(ctx)
        } else if profile.modules.source == ModelSource::LocalDir {
            match self
                .load_models_from_local_dir(&eq.id, profile, Some(&mut session), &caps)
                .await
            {
                Ok(ctx) => Ok(ctx),
                Err(err) => {
                    if let Err(close_err) = session.close().await {
                        tracing::warn!(
                            device = %eq.id,
                            error = %close_err,
                            "failed to close NETCONF session"
                        );
                    }
                    return Err(err);
                }
            }
        } else {
            let mut cache = self.cache.clone();
            nos_devices::sync::load_models(&eq.id, &mut session, profile, &mut cache).await
        };

        if let Err(e) = session.close().await {
            tracing::warn!(
                device = %eq.id,
                error = %e,
                "failed to close NETCONF session"
            );
        }

        let schema = res_schema.map_err(|e| NorthError::Device(Box::new(e)))?;
        let recorded = self.record_schema(&eq.id, caps.clone(), schema);
        self.replicate_schema_bundle_if_needed(&recorded, author)?;
        Inventory::on(&self.store)
            .memorize_capabilities(&eq.id, &caps, author, now())
            .map_err(|e| NorthError::Device(Box::new(e)))?;

        Ok(recorded)
    }

    async fn ensure_device_ready(&self, id: &DeviceId, author: &str) -> Result<(), NorthError> {
        let (record, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
        if adapter_settings(profile).is_some() {
            return Ok(());
        }
        if record.capabilities.is_empty() {
            self.load_models_internal(id, author).await?;
        }
        Ok(())
    }

    async fn ensure_service_device_ready(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> Result<(), NorthError> {
        self.ensure_device_ready(id, author).await?;
        let (record, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
        if adapter_settings(profile).is_some() {
            return Ok(());
        }
        let schema = self
            .obtain_or_rebuild_schema(&record, profile)
            .map_err(NorthError::Device)?;
        let stored = self
            .store
            .read_config(id, &schema)
            .map_err(|error| NorthError::Storage(Box::new(error)))?;
        if stored.is_none() {
            self.sync_from_internal(id, author).await?;
        }
        Ok(())
    }

    async fn sync_from_internal(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> Result<SyncReport, NorthError> {
        let outcome = self.sync_from_unrecorded(id, author).await;
        if outcome.is_ok() {
            self.record_sync_status(id, "in-sync");
        }
        outcome
    }

    /// Remembers the synchronization state of a device for `show devices list`.
    fn record_sync_status(&self, id: &DeviceId, state: &'static str) {
        self.lock_schemas()
            .sync_status
            .insert(id.clone(), (state, now().0));
    }

    /// Text of the SYNC column of `show devices list`: the last known state and its time.
    fn sync_status_text(&self, id: &DeviceId) -> String {
        match self.lock_schemas().sync_status.get(id) {
            Some((state, millis)) => format!(
                "{state} ({})",
                nos_north::commands::format_timestamp(Timestamp(*millis))
            ),
            None => "unknown".to_owned(),
        }
    }

    /// NED schema mismatch text projected through the northbound device state.
    fn ned_warning_text(&self, id: &DeviceId) -> Option<String> {
        self.lock_schemas().ned_warnings.get(id).cloned()
    }

    async fn sync_from_unrecorded(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> Result<SyncReport, NorthError> {
        let (eq, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
        if let Some(adapter) = self.adapter_of(&eq, profile).map_err(NorthError::Device)? {
            return self.sync_from_adapter(&eq, adapter, author).await;
        }
        let target = self.resolve_device_ssh_target(&eq, Some(author))?;
        let connector = NetconfConnector::per_profile(
            self.profile_for_device(&eq, profile)
                .map_err(NorthError::Device)?,
        );
        let mut session = connector.open(&target, None).await.map_err(|e| {
            NorthError::Device(Box::new(DeviceError::from_connection(eq.id.clone(), e)))
        })?;

        let caps_session = session.capabilities().all_of_them.clone();
        let schema_already_ready = if let Some(schema) = self
            .ned_schema_for_device(&eq)
            .map_err(NorthError::Device)?
        {
            self.warn_ned_schema_mismatch(&eq, &schema, &caps_session);
            let schema = self.record_schema(&eq.id, caps_session.clone(), schema);
            self.publish_service_schema(&eq.id, &schema);
            Some(schema)
        } else if !eq.capabilities.is_empty() && eq.capabilities == caps_session {
            self.obtain_or_rebuild_schema(&eq, profile).ok()
        } else {
            None
        };

        let schema = match schema_already_ready {
            Some(ctx) => ctx,
            None if profile.modules.source == ModelSource::LocalDir => {
                match self
                    .load_models_from_local_dir(&eq.id, profile, Some(&mut session), &caps_session)
                    .await
                {
                    Ok(ctx) => ctx,
                    Err(err) => {
                        if let Err(err_ferm) = session.close().await {
                            tracing::warn!(
                                device = %eq.id,
                                error = %err_ferm,
                                "failed to close NETCONF session"
                            );
                        }
                        return Err(err);
                    }
                }
            }
            None => {
                let mut cache = self.cache.clone();
                match nos_devices::sync::load_models(&eq.id, &mut session, profile, &mut cache)
                    .await
                {
                    Ok(ctx) => ctx,
                    Err(e) => {
                        if let Err(err_ferm) = session.close().await {
                            tracing::warn!(
                                device = %eq.id,
                                error = %err_ferm,
                                "failed to close NETCONF session"
                            );
                        }
                        return Err(NorthError::Device(Box::new(e)));
                    }
                }
            }
        };

        let schema = self.record_schema(&eq.id, caps_session.clone(), schema);
        self.replicate_schema_bundle_if_needed(&schema, author)?;

        let mut settings = session.settings().cloned();
        if profile.name == nos_connect::profile::NED_ID_DEFAULT_PROFILE
            && let Some(settings) = settings.as_mut()
        {
            settings.read_filters = Self::ned_config_read_filters(&schema, &caps_session);
            session.update_settings(settings.clone());
        }
        let outcome = nos_devices::sync::sync_on_session(
            &mut session,
            &eq,
            settings.as_ref(),
            &schema,
            &self.store,
            author,
            now(),
        )
        .await;

        if let Err(e) = session.close().await {
            tracing::warn!(
                device = %eq.id,
                error = %e,
                "failed to close NETCONF session"
            );
        }

        let report = outcome.map_err(|e| NorthError::Device(Box::new(e)))?;
        if self
            .ned_schema_for_device(&eq)
            .map_err(NorthError::Device)?
            .is_some()
        {
            Inventory::on(&self.store)
                .memorize_capabilities(&eq.id, &caps_session, author, now())
                .map_err(|error| NorthError::Device(Box::new(error)))?;
        }
        tracing::info!(
            device = %eq.id,
            version = ?report.version,
            size = report.size,
            duration_ms = report.duration.as_millis() as u64,
            "sync-from finished"
        );

        self.record_schema(&eq.id, report.capabilities.clone(), schema);

        // Any call to `sync_from` outside `Command::SyncFrom` must close
        // unfinished transactions (WP127 spec). If closing fails here, we
        // log the error and still return the sync report
        // (`commands.rs` contract: `Command::SyncFrom` displays the report then
        // calls `close_transactions` again, an idempotent operation).
        match nos_txn::tracked::close_transactions_unfinished(
            &self.store,
            &eq.id,
            author,
            now(),
            &format!("sync-from {}", eq.id),
        ) {
            Ok(commits_clos) => {
                if !commits_clos.is_empty() {
                    self.lock_schemas()
                        .recent_closures
                        .insert(eq.id.clone(), commits_clos);
                }
            }
            Err(e) => {
                tracing::error!(
                    device = %eq.id,
                    error = %e,
                    "failed to close unfinished transactions after sync-from"
                );
            }
        }

        Ok(report)
    }

    async fn verify_internal_drifts(&self, id: &DeviceId) -> Result<DriftReport, NorthError> {
        let report = self.verify_drifts_unrecorded(id).await?;
        self.record_sync_status(id, report.state.nso_label());
        Ok(report)
    }

    async fn verify_drifts_unrecorded(&self, id: &DeviceId) -> Result<DriftReport, NorthError> {
        self.ensure_device_ready(id, "check-sync").await?;
        let (eq, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
        if let Some(adapter) = self.adapter_of(&eq, profile).map_err(NorthError::Device)? {
            return self.verify_adapter_drifts(&eq, adapter).await;
        }

        let schema = match self.obtain_or_rebuild_schema(&eq, profile) {
            Ok(s) => s,
            Err(e) if matches!(*e, DeviceError::UnknownCapabilities { .. }) => {
                let empty = ContextBuilder::new().compile().map_err(|source| {
                    NorthError::Device(Box::new(DeviceError::Models {
                        device: eq.id.clone(),
                        source,
                    }))
                })?;
                Arc::new(empty)
            }
            Err(e) => return Err(NorthError::Device(e)),
        };

        let connector = NetconfConnector::per_profile(
            self.profile_for_device(&eq, profile)
                .map_err(NorthError::Device)?,
        );
        let key = self.effective_master_key()?;
        nos_devices::drifts::verify_drifts_with_key(
            &connector,
            &eq,
            None,
            &schema,
            &self.store,
            key.as_deref(),
        )
        .await
        .map_err(|e| NorthError::Device(Box::new(e)))
    }

    fn read_internal_config(
        &self,
        id: &DeviceId,
        version: Option<CommitNumber>,
    ) -> Result<Option<DataTree>, NorthError> {
        let (eq, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;

        let schema = match self.obtain_or_rebuild_schema(&eq, profile) {
            Ok(s) => s,
            Err(e)
                if version.is_none() && matches!(*e, DeviceError::UnknownCapabilities { .. }) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(NorthError::Device(e)),
        };

        match version {
            None => self
                .store
                .read_config(id, &schema)
                .map(|opt| opt.map(|c| c.tree))
                .map_err(|e| NorthError::Storage(Box::new(e))),
            Some(number_value) => self
                .store
                .read_version(id, number_value, &schema)
                .map_err(|e| NorthError::Storage(Box::new(e))),
        }
    }

    fn compute_plan_internal(
        &self,
        id: &DeviceId,
        target: ModificationTarget,
    ) -> Result<Plan, NorthError> {
        let (eq, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
        let settings = if let Some(adapter_cfg) = adapter_settings(profile) {
            self.adapters_for(id, &profile.name, &adapter_cfg)
                .map_err(NorthError::Device)?;
            adapter_effective_settings(profile)
        } else {
            let effective_profile = self
                .profile_for_device(&eq, profile)
                .map_err(NorthError::Device)?;
            eq.offline_settings(&effective_profile)
                .map_err(|e| NorthError::Device(Box::new(e)))?
        };
        let schema = self
            .obtain_or_rebuild_schema(&eq, profile)
            .map_err(NorthError::Device)?;
        let inventory = Inventory::on(&self.store);
        nos_txn::plan::prepare_plan(id, target, &inventory, &self.store, &schema, &settings)
            .map_err(|e| NorthError::Transaction(Box::new(e)))
    }

    async fn apply_plan_internal(
        &self,
        plan: &Plan,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> Result<ApplicationReport, NorthError> {
        let (eq, ref profile) = self
            .device_and_profile(&plan.device)
            .map_err(NorthError::Device)?;
        if adapter_settings(profile).is_some() {
            if let Some(expected_value) = fingerprint
                && expected_value != plan.fingerprint
            {
                return Err(NorthError::Transaction(Box::new(
                    nos_txn::errors::TxnError::DifferentFingerprint {
                        expected_value,
                        computed: plan.fingerprint,
                    },
                )));
            }
            let schema = self
                .obtain_or_rebuild_schema(&eq, profile)
                .map_err(NorthError::Device)?;
            let before_kickers = self
                .store
                .read_config(&plan.device, &schema)
                .ok()
                .flatten()
                .map(|stored| stored.tree)
                .unwrap_or_else(|| DataTree::new(Arc::clone(&schema)));
            let tx_plan = self
                .schedule_transaction(
                    vec![(
                        plan.device.clone(),
                        ModificationTarget::Wanted(plan.desired.clone()),
                    )],
                    None,
                    None,
                )
                .await?;
            if let Some(dev_plan) = tx_plan.plan_of(&plan.device)
                && dev_plan.plan.version_base != plan.version_base
            {
                self.transactions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&tx_plan.id);
                let present = self
                    .store
                    .read_config(&plan.device, &schema)
                    .ok()
                    .flatten()
                    .map(|c| c.version);
                return Err(NorthError::Transaction(Box::new(
                    nos_txn::errors::TxnError::ExpiredPlan {
                        device: plan.device.clone(),
                        base: plan.version_base,
                        present,
                    },
                )));
            }
            let report = self
                .apply_transaction(&tx_plan, Some(tx_plan.fingerprint), message, author)
                .await?;
            let outcome = match report.outcome {
                nos_txn::transaction::TransactionResult::WasApplied { version } => {
                    nos_txn::application::ApplicationResult::Applied(version)
                }
                nos_txn::transaction::TransactionResult::NothingToDo
                | nos_txn::transaction::TransactionResult::Waiting { .. } => {
                    nos_txn::application::ApplicationResult::NothingToDo
                }
            };
            if matches!(outcome, nos_txn::application::ApplicationResult::Applied(_))
                && let Ok(Some(after)) = self.store.read_config(&plan.device, &schema)
                && let Ok(kicker_config) = self.running_server_kicker_tree()
            {
                self.dispatch_data_kickers(
                    &kicker_config,
                    &before_kickers,
                    &after.tree,
                    report.id.to_string(),
                )
                .await;
            }
            return Ok(ApplicationReport {
                id: report.id,
                outcome,
                sent: report.sent.get(&plan.device).cloned().unwrap_or_default(),
                chronology: report.chronology,
                warnings: report.warnings,
            });
        }
        let effective_profile = self
            .profile_for_device(&eq, profile)
            .map_err(NorthError::Device)?;
        let settings = eq
            .offline_settings(&effective_profile)
            .map_err(|e| NorthError::Device(Box::new(e)))?;
        let schema = self
            .obtain_or_rebuild_schema(&eq, profile)
            .map_err(NorthError::Device)?;
        let before_kickers = self
            .store
            .read_config(&plan.device, &schema)
            .ok()
            .flatten()
            .map(|stored| stored.tree)
            .unwrap_or_else(|| DataTree::new(Arc::clone(&schema)));
        let connector = self.fenced_connector(NetconfConnector::per_profile(effective_profile))?;
        let options = OptionsApplication {
            fingerprint_expected: fingerprint,
            timestamp: now(),
            author: author.to_owned(),
            message: message.to_owned(),
            schema: Arc::clone(&schema),
            settings,
            master_key: self.effective_master_key()?,
        };
        // This path explicitly calls `NetconfConnector`; the other transports are
        // wired by later packages, even if the profile declares several.
        let transport = "netconf";
        let transaction_id = plan.id.to_string();
        let span =
            crate::observability::span_transaction_j5(&transaction_id, &profile.name, transport);
        let start = std::time::Instant::now();
        let outcome =
            nos_txn::application::apply_plan(plan, &connector, &eq, &self.store, &options)
                .instrument(span)
                .await
                .map_err(|e| NorthError::Transaction(Box::new(e)));
        let network_error = matches!(
            &outcome,
            Err(NorthError::Transaction(error))
                if matches!(error.as_ref(), nos_txn::errors::TxnError::DeviceFailure { source, .. }
                    if matches!(source.cause(),
                        nos_connect::errors::ConnectionError::Network { .. }
                            | nos_connect::errors::ConnectionError::Ssh { .. }
                            | nos_connect::errors::ConnectionError::TimeoutExceeded { .. }
                            | nos_connect::errors::ConnectionError::ClosedSession
                            | nos_connect::errors::ConnectionError::InvalidFrame { .. }))
        );
        crate::observability::observer_transaction_j5(
            &profile.name,
            transport,
            outcome.is_ok(),
            network_error,
            start.elapsed(),
        );
        if outcome.as_ref().is_ok_and(|report| {
            matches!(
                &report.outcome,
                nos_txn::application::ApplicationResult::Applied(_)
            )
        }) && let Ok(Some(after)) = self.store.read_config(&plan.device, &schema)
            && let Ok(kicker_config) = self.running_server_kicker_tree()
        {
            self.dispatch_data_kickers(
                &kicker_config,
                &before_kickers,
                &after.tree,
                plan.id.to_string(),
            )
            .await;
        }
        outcome
    }

    fn schema_for_commit(&self, fingerprint: &SchemaFingerprint) -> Option<Arc<YangContext>> {
        let found = self.lock_schemas().by_fingerprint.get(fingerprint).cloned();
        if let Some(ctx) = found {
            return Some(ctx);
        }

        let path_borrowed = self.schema_fingerprint_path(fingerprint);
        if let Ok(bytes) = std::fs::read(&path_borrowed)
            && let Ok(set) = ModuleSet::from_library_xml(&bytes, "ietf-datastores:running")
            && let Ok(builder) = ContextBuilder::from_set(&set, &self.cache)
            && let Ok(compile) = builder.compile()
        {
            let ctx = Arc::new(compile);
            let mut state = self.lock_schemas();
            let canonical_form = Arc::clone(
                state
                    .by_fingerprint
                    .entry(ctx.fingerprint())
                    .or_insert_with(|| Arc::clone(&ctx)),
            );
            return Some(canonical_form);
        }

        if let Some(ctx) = self.hydrate_schema_from_store(fingerprint) {
            return Some(ctx);
        }

        let devices = match Inventory::on(&self.store).list_entries() {
            Ok(devices) => devices,
            Err(error) => {
                tracing::error!(error = %error, "cannot read the inventory to find a schema");
                return None;
            }
        };
        let profiles_guard = self.profiles.read().unwrap_or_else(PoisonError::into_inner);
        for eq in devices {
            if let Some(profile) = profiles_guard.obtain(&eq.profile)
                && let Ok(ctx) = self.obtain_or_rebuild_schema(&eq, profile)
                && ctx.fingerprint() == *fingerprint
            {
                return Some(ctx);
            }
        }
        None
    }

    fn memory_service(&self) -> Result<ServiceMemory, nos_services::errors::ServiceError> {
        if self.lsa_top().is_some() {
            // On a top node the two-stage queue writes the memory of a service when the lower nodes
            // have accepted it, behind the back of this cache: read the store every time.
            return load_memory_store(&self.store).map_err(|error| {
                nos_services::errors::ServiceError::MemoryStorage {
                    reason: error.to_string(),
                }
            });
        }
        let mut memory = self
            .memory_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if memory.is_none() {
            *memory = Some(load_memory_store(&self.store).map_err(|error| {
                nos_services::errors::ServiceError::MemoryStorage {
                    reason: error.to_string(),
                }
            })?);
        }
        memory
            .clone()
            .ok_or_else(|| nos_services::errors::ServiceError::MemoryStorage {
                reason: "service memory unavailable".to_owned(),
            })
    }

    fn schema_service(&self, point: &str) -> Option<Arc<YangContext>> {
        let schemas = self
            .schemas_services
            .by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let packages = self
            .schemas_services
            .by_package
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        schemas
            .values()
            .chain(packages.values())
            .find_map(|schema| {
                fn find_it(node: nos_yang::schema::NodeSchema<'_>, point: &str) -> bool {
                    if node.service_point().as_deref() == Some(point) {
                        return true;
                    }
                    node.children_data()
                        .into_iter()
                        .any(|child| find_it(child, point))
                }
                schema
                    .roots()
                    .into_iter()
                    .any(|root| find_it(root, point))
                    .then(|| Arc::clone(schema))
            })
    }

    fn point_instance(&self, instance: &IdInstance) -> Option<String> {
        let path = instance.path().ok()?;
        let devices = self
            .schemas_services
            .by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let packages = self
            .schemas_services
            .by_package
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        devices
            .values()
            .chain(packages.values())
            .find_map(|schema| {
                for end in 0..path.steps().len() {
                    let schema_path = nos_data::path::DataPath::from_steps(
                        path.steps()[..=end]
                            .iter()
                            .map(|step| {
                                nos_data::path::Step::new_value(
                                    step.module.as_deref(),
                                    &step.name,
                                    nos_data::path::Predicate::NoneValue,
                                )
                            })
                            .collect(),
                    );
                    if let Some(point) = schema
                        .node(&schema_path.to_string())
                        .ok()
                        .and_then(|node| node.service_point())
                    {
                        return Some(point);
                    }
                }
                None
            })
    }

    /// Counts the persisted instances whose schema resolves the service point (both classic
    /// FASTMAP memory annexes and nano-service data annexes, deduplicated by instance path).
    pub fn active_service_instances(&self) -> Result<BTreeMap<String, f64>> {
        let mut seen = BTreeSet::new();
        let mut counts = BTreeMap::new();
        for prefix in [MEMORY_ANNEX_PREFIX, DATA_ANNEX_PREFIX] {
            for key in self.store.annex_keys(prefix)? {
                let Some(text) = key.strip_prefix(prefix) else {
                    continue;
                };
                if !seen.insert(text.to_owned()) {
                    continue;
                }
                let path = nos_data::path::DataPath::parse(text)
                    .with_context(|| format!("invalid instance path in the annex {key}"))?;
                let instance = IdInstance::from_path(&path);
                if let Some(point) = self.point_instance(&instance) {
                    *counts.entry(point).or_insert(0.0) += 1.0;
                }
            }
        }
        Ok(counts)
    }

    /// Integer active service instance counts per service point for the live Prometheus exporter.
    pub fn active_service_instances_counts(&self) -> BTreeMap<String, u64> {
        self.active_service_instances()
            .unwrap_or_default()
            .into_iter()
            .map(|(point, count)| (point, count as u64))
            .collect()
    }

    fn instances_by_package(
        &self,
    ) -> Result<std::collections::BTreeMap<String, Vec<String>>, nos_services::errors::ServiceError>
    {
        let owners: BTreeMap<(String, String), String> = self
            .schemas_services
            .by_package
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .flat_map(|(package, schema)| {
                schema
                    .service_points()
                    .into_iter()
                    .map(|(_, node)| {
                        (
                            (node.module().to_owned(), node.name().to_owned()),
                            package.clone(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let memory = self.memory_service()?;
        let mut results = BTreeMap::<String, Vec<String>>::new();
        for instance in memory.instances() {
            let Ok(path) = instance.path() else {
                continue;
            };
            let Some(step) = path.steps().first() else {
                continue;
            };
            let Some(module) = step.module.as_deref() else {
                continue;
            };
            if let Some(package) = owners.get(&(module.to_owned(), step.name.clone())) {
                results
                    .entry(package.clone())
                    .or_default()
                    .push(instance.text().to_owned());
            }
        }
        Ok(results)
    }

    fn load_service_data(
        &self,
        xml: &str,
        schema: &Arc<YangContext>,
    ) -> Result<DataTree, nos_services::errors::ServiceError> {
        let xml_cleaned = xml.trim_start();
        let envelope = if xml_cleaned.starts_with("<data") || xml_cleaned.starts_with("<config") {
            xml.to_owned()
        } else {
            format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{xml}</data>")
        };
        nos_data::codec_xml::decoder_xml(
            schema,
            envelope.as_bytes(),
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .map_err(|e| nos_services::errors::ServiceError::Data(Box::new(e)))
    }

    /// Merges the active server configuration (candidate override, server candidate, or committed
    /// annex) and the projected `/tailf-ncs:devices` inventory into `data`.
    async fn merge_server_and_inventory_data(
        &self,
        data: &mut DataTree,
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
    ) -> Result<(), NorthError> {
        self.merge_server_data(data, server_config_override, server_schema)
            .await?;
        self.merge_inventory_data(data).await
    }

    async fn merge_server_data(
        &self,
        data: &mut DataTree,
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
    ) -> Result<(), NorthError> {
        let schema = Arc::clone(data.schema());
        let server_data = match server_config_override {
            Some(bytes) => Some(bytes.to_vec()),
            None => {
                let candidate_server_data = self
                    .server_candidate_data
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                match candidate_server_data {
                    Some(bytes) => Some(bytes),
                    None => self
                        .store
                        .read_annex(SERVER_CONFIG_ANNEX_KEY)
                        .map_err(|e| NorthError::Storage(Box::new(e)))?,
                }
            }
        };
        if let Some(bytes) = server_data {
            let text = String::from_utf8(bytes).map_err(|e| NorthError::Usage {
                message: format!("invalid stored server configuration: {e}"),
            })?;
            if !text.trim().is_empty() {
                let envelope = format!(
                    "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{text}</data>"
                );
                match nos_data::codec_xml::decoder_xml(
                    &schema,
                    envelope.as_bytes(),
                    &nos_data::codec_xml::DecodingOptions::default(),
                ) {
                    Ok(config) => {
                        merge_tree_contents(data, &config)
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                    }
                    Err(error) => {
                        if let Some(full_schema) = server_schema {
                            let full_tree = nos_data::codec_xml::decoder_xml(
                                full_schema,
                                envelope.as_bytes(),
                                &nos_data::codec_xml::DecodingOptions::default(),
                            )
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                            for (path, node) in full_tree.browse() {
                                let Some(value) = node.value() else {
                                    continue;
                                };
                                let schema_path = nos_data::path::DataPath::from_steps(
                                    path.steps()
                                        .iter()
                                        .map(|step| {
                                            nos_data::path::Step::new_value(
                                                step.module.as_deref(),
                                                &step.name,
                                                nos_data::path::Predicate::NoneValue,
                                            )
                                        })
                                        .collect(),
                                );
                                if schema.node(&schema_path.to_string()).is_ok() {
                                    data.define_text(&path, &value.canonical_form())
                                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                                }
                            }
                        } else {
                            return Err(NorthError::Data(Box::new(error)));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn merge_inventory_data(&self, data: &mut DataTree) -> Result<(), NorthError> {
        let schema = Arc::clone(data.schema());
        if schema.node("/tailf-ncs:devices/device").is_err() {
            return Ok(());
        }
        let devices = self.list_devices().await?;
        let loaded_namespaces: BTreeSet<String> = schema
            .modules_ref()
            .iter()
            .map(|module| module.namespace.clone())
            .collect();
        let mut lines = Vec::with_capacity(devices.len());
        let mut ned_ids = BTreeMap::<String, String>::new();
        let mut dev_authgroups = BTreeMap::<String, String>::new();
        for device in devices {
            if let Ok(Some(ned_id)) = Inventory::on(&self.store).ned_id(&device.id)
                && let Some((namespace, _)) = ned_id.rsplit_once(':')
                && loaded_namespaces.contains(namespace)
            {
                ned_ids.insert(device.id.as_str().to_owned(), ned_id);
            }
            let ag = match &device.identifiers {
                nos_devices::inventory::CredentialsSource::Authgroup(name) => name.clone(),
                nos_devices::inventory::CredentialsSource::Environment { .. }
                | nos_devices::inventory::CredentialsSource::Digits(_) => "default".to_owned(),
            };
            dev_authgroups.insert(device.id.as_str().to_owned(), ag);
            lines.push(nos_compat::ncs_models::InventoryLine {
                name: device.id.as_str().to_owned(),
                address: device.host,
                port: device.port,
                profile: device.profile,
            });
        }
        if let Ok(inventory) =
            nos_compat::ncs_models::project_inventory_with_ned_ids(&schema, &lines, &ned_ids)
        {
            merge_tree_contents(data, &inventory).map_err(|e| NorthError::Data(Box::new(e)))?;
            let has_authgroup = schema.node("/tailf-ncs:devices/device/authgroup").is_ok();
            let has_admin_state = schema
                .node("/tailf-ncs:devices/device/state/admin-state")
                .is_ok();
            let has_ned_warning = schema
                .node("/tailf-ncs:devices/device/state/ned-warning")
                .is_ok();
            for line in &lines {
                let base = format!("/tailf-ncs:devices/device[name='{}']", line.name);
                if has_authgroup
                    && let Ok(path) = nos_data::path::DataPath::parse(&format!("{base}/authgroup"))
                {
                    let ag = dev_authgroups
                        .get(&line.name)
                        .map(String::as_str)
                        .unwrap_or("default");
                    let _ = data.define_text(&path, ag);
                }
                if has_admin_state
                    && let Ok(path) =
                        nos_data::path::DataPath::parse(&format!("{base}/state/admin-state"))
                {
                    let _ = data.define_text(&path, "unlocked");
                }
                if has_ned_warning
                    && let Ok(id) = DeviceId::new(&line.name)
                    && let Some(warning) = self.ned_warning_text(&id)
                    && let Ok(path) =
                        nos_data::path::DataPath::parse(&format!("{base}/state/ned-warning"))
                {
                    let _ = data.define_text(&path, &warning);
                }
            }
        }
        Ok(())
    }

    /// Loads a device's running copy into `base_configs` (recording its commit version in
    /// `freshness.copies`) and seeds `working_configs` with the candidate tree when present,
    /// otherwise with the running copy.
    fn load_service_device_with_base(
        &self,
        name: &str,
        candidate_map: &BTreeMap<String, &DataTree>,
        base_configs: &mut DevicesState,
        working_configs: &mut DevicesState,
        freshness: &mut ServiceFreshness,
    ) -> Result<bool, NorthError> {
        let id = DeviceId::new(name).map_err(|e| NorthError::Usage {
            message: e.to_string(),
        })?;
        let (record, ref profile) = self.device_and_profile(&id).map_err(NorthError::Device)?;
        let schema_device = self
            .obtain_or_rebuild_schema(&record, profile)
            .map_err(NorthError::Device)?;
        let stored = self
            .store
            .read_config(&id, &schema_device)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        let (has_stored, base_tree) = if let Some(config) = stored {
            freshness.copies.insert(name.to_owned(), config.version);
            (true, config.tree)
        } else {
            (false, DataTree::new(schema_device))
        };
        let working = candidate_map
            .get(name)
            .map(|tree| (*tree).clone())
            .unwrap_or_else(|| base_tree.clone());
        base_configs.insert(name.to_owned(), base_tree);
        working_configs.insert(name.to_owned(), working);
        Ok(has_stored || candidate_map.contains_key(name))
    }

    /// The schema in which a service request is read: the one of its service point.
    fn request_schema(
        &self,
        request: &nos_north::commands::ServiceRequest,
    ) -> Result<Arc<YangContext>, NorthError> {
        let point = match request {
            nos_north::commands::ServiceRequest::Create { point, .. }
            | nos_north::commands::ServiceRequest::Modify { point, .. }
            | nos_north::commands::ServiceRequest::Delete { point, .. }
            | nos_north::commands::ServiceRequest::Redeploy { point, .. } => point.as_str(),
        };
        self.schema_service(point).ok_or_else(|| NorthError::Usage {
            message: format!("no schema loaded for service point {point}"),
        })
    }

    /// Prepares the data tree, operations, and LSA target list for one same-schema classic batch.
    async fn prepare_classic_group_inputs(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
    ) -> Result<
        (
            DataTree,
            Vec<OperationService>,
            Vec<(IdInstance, ServiceOperationKind, Vec<DeviceId>)>,
        ),
        NorthError,
    > {
        let mut merged: Option<DataTree> = None;
        let mut operations = Vec::with_capacity(requests.len());
        let mut prepared: Vec<(IdInstance, ServiceOperationKind, Vec<DeviceId>)> = Vec::new();
        for request in requests {
            let (point, data_xml, key, kind) = match request {
                nos_north::commands::ServiceRequest::Create { point, data_xml } => (
                    point.as_str(),
                    Some(data_xml.as_str()),
                    None,
                    ServiceOperationKind::Create,
                ),
                nos_north::commands::ServiceRequest::Modify {
                    point,
                    key,
                    data_xml,
                } => (
                    point.as_str(),
                    Some(data_xml.as_str()),
                    Some(key.as_str()),
                    ServiceOperationKind::Modify,
                ),
                nos_north::commands::ServiceRequest::Delete { point, key } => (
                    point.as_str(),
                    None,
                    Some(key.as_str()),
                    ServiceOperationKind::Delete,
                ),
                nos_north::commands::ServiceRequest::Redeploy { point, key } => (
                    point.as_str(),
                    None,
                    Some(key.as_str()),
                    ServiceOperationKind::Redeploy,
                ),
            };
            let schema = self.request_schema(request)?;
            let data = if let Some(xml) = data_xml {
                self.load_service_data(xml, &schema)
                    .map_err(|e| NorthError::Service(Box::new(e)))?
            } else {
                let suffix = key.unwrap_or_default();
                let annexes = self
                    .store
                    .annex_keys("service_donnees/")
                    .map_err(|e| NorthError::Storage(Box::new(e)))?;
                let mut found = None;
                for annex in annexes {
                    let Some(texte_id) = annex.strip_prefix("service_donnees/") else {
                        continue;
                    };
                    let Ok(chemin_id) = nos_data::path::DataPath::parse(texte_id) else {
                        continue;
                    };
                    let id = IdInstance::from_path(&chemin_id);
                    if self.point_instance(&id).as_deref() != Some(point)
                        || !instance_key_matches(&chemin_id, suffix)
                    {
                        continue;
                    }
                    let bytes = self
                        .store
                        .read_annex(&annex)
                        .map_err(|e| NorthError::Storage(Box::new(e)))?
                        .ok_or_else(|| NorthError::Usage {
                            message: "service data annex missing".to_owned(),
                        })?;
                    found = Some(String::from_utf8(bytes).map_err(|e| NorthError::Usage {
                        message: e.to_string(),
                    })?);
                    break;
                }
                let xml = found.ok_or_else(|| NorthError::Usage {
                    message: "unknown service instance".to_owned(),
                })?;
                self.load_service_data(&xml, &schema)
                    .map_err(|e| NorthError::Service(Box::new(e)))?
            };
            let path = data
                .browse()
                .find_map(|(path, _)| {
                    let schema_path = nos_data::path::DataPath::from_steps(
                        path.steps()
                            .iter()
                            .map(|step| {
                                nos_data::path::Step::new_value(
                                    step.module.as_deref(),
                                    &step.name,
                                    nos_data::path::Predicate::NoneValue,
                                )
                            })
                            .collect(),
                    );
                    schema
                        .node(&schema_path.to_string())
                        .ok()
                        .and_then(|node| node.service_point())
                        .filter(|candidate| candidate == point)
                        .map(|_| path)
                })
                .ok_or_else(|| NorthError::Usage {
                    message: "the XML contains no service instance for its service point"
                        .to_owned(),
                })?;
            let instance = IdInstance::from_path(&path);
            if let Some(key) = key
                && !instance_key_matches(&path, key)
            {
                return Err(NorthError::Usage {
                    message: "the XML key does not match the requested key".to_owned(),
                });
            }
            operations.push(match kind {
                ServiceOperationKind::Create => OperationService::Create {
                    instance: instance.clone(),
                    point: point.to_owned(),
                },
                ServiceOperationKind::Modify | ServiceOperationKind::Redeploy => {
                    OperationService::Modify {
                        instance: instance.clone(),
                        point: point.to_owned(),
                    }
                }
                ServiceOperationKind::Delete => OperationService::Delete {
                    instance: instance.clone(),
                },
            });
            let dispatch_inputs = self
                .lsa_top()
                .as_ref()
                .map(|top| lsa_dispatch_inputs(&data, top))
                .unwrap_or_default();
            prepared.push((instance, kind, dispatch_inputs));
            // One tree for the whole cycle: the instance data of every request is grafted into the
            // first one (same schema, checked by the graft itself).
            match merged.as_mut() {
                None => merged = Some(data),
                Some(all) => {
                    merge_tree_contents(all, &data).map_err(|e| NorthError::Data(Box::new(e)))?;
                }
            }
        }
        let mut data = merged.ok_or_else(|| NorthError::Usage {
            message: "no service request to schedule".to_owned(),
        })?;
        self.merge_server_data(&mut data, server_config_override, server_schema)
            .await?;
        if let Some(top) = self.lsa_top() {
            // Dispatch maps are part of the candidate server tree. Include their targets after
            // merging that tree, while keeping selectors discovered in the service request.
            let configured = lsa_dispatch_inputs(&data, &top);
            for (_, _, targets) in &mut prepared {
                let mut seen = targets.iter().cloned().collect::<BTreeSet<_>>();
                for target in &configured {
                    if seen.insert(target.clone()) {
                        targets.push(target.clone());
                    }
                }
            }
        }
        // Inventory projection supplies the server-side device list to the service cycle, but
        // those device names must not become implicit dispatch selectors.
        self.merge_inventory_data(&mut data).await?;
        for (_, _, targets) in &prepared {
            for target in targets {
                if Inventory::on(&self.store)
                    .obtain(target)
                    .map_err(|error| NorthError::Device(Box::new(error)))?
                    .is_some()
                {
                    self.ensure_service_device_ready(target, "service-commit")
                        .await?;
                }
            }
        }
        Ok((data, operations, prepared))
    }

    /// Computes one classic service group on `working_configs`, loading missing devices from the
    /// store into both `base_configs` and `working_configs` (seeded with `candidate_map`).
    #[allow(clippy::too_many_arguments)]
    async fn compute_classic_group_on_configs(
        &self,
        data: &DataTree,
        operations: &[OperationService],
        prepared: &[(IdInstance, ServiceOperationKind, Vec<DeviceId>)],
        candidate_map: &BTreeMap<String, &DataTree>,
        base_configs: &mut DevicesState,
        working_configs: &mut DevicesState,
        memory: &ServiceMemory,
        freshness: &mut ServiceFreshness,
        resource_overlay: &mut nos_services::resource_manager::overlay::AllocationOverlay,
    ) -> Result<nos_services::cycle::PlanService, NorthError> {
        let cycle = CycleServices::new(
            Arc::clone(&self.services_registry),
            Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
        );
        let mut device_names = BTreeSet::new();
        // Templates and Python callbacks decide where to write; the FASTMAP plan identifies the
        // actual destinations after all lower-node copies have been loaded.
        let lsa_top = self.lsa_top();
        let inventory_devices = if lsa_top.is_some() {
            self.list_devices()
                .await?
                .into_iter()
                .map(|device| device.id.as_str().to_owned())
                .collect::<BTreeSet<_>>()
        } else {
            BTreeSet::new()
        };
        let mut lsa_targets = BTreeMap::new();
        for (instance, kind, targets) in prepared {
            if !matches!(kind, ServiceOperationKind::Create) {
                if !memory.instances().contains(instance) {
                    return Err(NorthError::Service(Box::new(
                        nos_services::errors::ServiceError::InstanceUnknown {
                            instance: instance.clone(),
                        },
                    )));
                }
                device_names.extend(
                    memory
                        .device_instances(instance)
                        .map_err(|e| NorthError::Service(Box::new(e)))?,
                );
            }
            if let Some(top) = &lsa_top
                && !matches!(kind, ServiceOperationKind::Delete)
            {
                let placements = top.place(targets).map_err(|e| NorthError::Usage {
                    message: describe_failure(&e),
                })?;
                device_names.extend(
                    placements
                        .into_iter()
                        .map(|placement| placement.lower_node.as_str().to_owned()),
                );
            }
            lsa_targets.insert(instance.clone(), targets.clone());
        }
        if let Some(top) = &lsa_top {
            for node in top.map().nodes() {
                if inventory_devices.contains(node.inventory_device.as_str()) {
                    device_names.insert(node.inventory_device.as_str().to_owned());
                }
            }
            self.refresh_lower_copies(top, &device_names).await?;
        }
        for name in device_names {
            if !base_configs.contains_key(&name) {
                self.load_service_device_with_base(
                    &name,
                    candidate_map,
                    base_configs,
                    working_configs,
                    freshness,
                )?;
            }
        }
        // Preload synced inventory device configs into `working_configs` so Python callbacks can
        // read `root.ncs__devices.device[name].config...` on the first pass; only touched devices
        // are promoted into `base_configs` and `freshness.copies`.
        let mut preloaded_base: BTreeMap<String, (DataTree, Option<CommitNumber>)> =
            BTreeMap::new();
        if let Ok(entries) = Inventory::on(&self.store).list_entries() {
            for entry in entries {
                let name = entry.id.as_str().to_owned();
                if working_configs.contains_key(&name) {
                    continue;
                }
                let Ok((record, ref profile)) = self.device_and_profile(&entry.id) else {
                    continue;
                };
                let Ok(schema_device) = self.obtain_or_rebuild_schema(&record, profile) else {
                    continue;
                };
                if let Ok(Some(config)) = self.store.read_config(&entry.id, &schema_device) {
                    let working = candidate_map
                        .get(&name)
                        .map(|tree| (*tree).clone())
                        .unwrap_or_else(|| config.tree.clone());
                    preloaded_base.insert(name.clone(), (config.tree, Some(config.version)));
                    working_configs.insert(name, working);
                }
            }
        }
        for operation in operations {
            let instance = operation.instance();
            let memory_key = format!("{MEMORY_ANNEX_PREFIX}{}", instance.text());
            freshness.annexes.insert(
                memory_key.clone(),
                self.store
                    .commit_number_annex(&memory_key)
                    .map_err(|e| NorthError::Storage(Box::new(e)))?,
            );
            let data_key = format!("{DATA_ANNEX_PREFIX}{}", instance.text());
            freshness.annexes.insert(
                data_key.clone(),
                self.store
                    .commit_number_annex(&data_key)
                    .map_err(|e| NorthError::Storage(Box::new(e)))?,
            );
        }
        let mut plan = None;
        let group_start_overlay = resource_overlay.clone();
        let mut winning_overlay = None;
        for _ in 0..8 {
            let attempt_overlay = Arc::new(Mutex::new(group_start_overlay.clone()));
            let entry = CycleEntry {
                data,
                configs: working_configs,
                memory,
                operations,
            };
            let computed = if let Some(top) = &lsa_top {
                top.dispatcher()
                    .plan_cycle_with_schemas(
                        &self.services_registry,
                        Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
                        &entry,
                        &lsa_targets,
                    )
                    .map_err(|e| NorthError::Usage {
                        message: describe_failure(&e),
                    })?
            } else {
                cycle
                    .compute_with_resources(&entry, &attempt_overlay)
                    .map_err(|e| match e {
                        nos_services::errors::ServiceError::AbsentDeviceSchema { device } => {
                            let message = format!(
                                "device '{device}' has never been synchronized: run sync-from first"
                            );
                            tracing::warn!(%device, "service commit refused: device never synchronized");
                            lsa_denial(nos_north::errors::ErrorLabel::OperationFailed, &message)
                        }
                        nos_services::errors::ServiceError::ResourceManager(rm_err) => {
                            resource_manager::rm_error_to_north(*rm_err)
                        }
                        other => NorthError::Service(Box::new(other)),
                    })?
            };
            let missing = computed
                .touched_devices()
                .into_iter()
                .filter(|name| !base_configs.contains_key(name))
                .collect::<Vec<_>>();
            let mut loaded = false;
            for name in missing {
                if let Some((base_tree, version)) = preloaded_base.remove(&name) {
                    if let Some(version) = version {
                        freshness.copies.insert(name.clone(), version);
                    }
                    base_configs.insert(name, base_tree);
                    continue;
                }
                let id = DeviceId::new(&name).map_err(|error| NorthError::Usage {
                    message: error.to_string(),
                })?;
                if Inventory::on(&self.store)
                    .obtain(&id)
                    .map_err(|error| NorthError::Device(Box::new(error)))?
                    .is_some()
                {
                    self.ensure_service_device_ready(&id, "service-commit")
                        .await?;
                }
                loaded |= matches!(
                    self.load_service_device_with_base(
                        &name,
                        candidate_map,
                        base_configs,
                        working_configs,
                        freshness,
                    ),
                    Ok(true)
                );
            }
            plan = Some(computed);
            winning_overlay = Some(attempt_overlay);
            if !loaded {
                break;
            }
        }
        if let Some(ov) = winning_overlay {
            *resource_overlay = ov.lock().unwrap_or_else(PoisonError::into_inner).clone();
        }
        let plan = plan.ok_or_else(|| NorthError::Usage {
            message: "the service cycle produced no plan".to_owned(),
        })?;
        if let Some(top) = &lsa_top {
            for name in plan.touched_devices() {
                let id = DeviceId::new(&name).map_err(|_| NorthError::Usage {
                    message: format!("service output targets invalid equipment '{name}'"),
                })?;
                if !inventory_devices.contains(&name) && top.lower_node_of(&id).is_none() {
                    let service = plan
                        .operations()
                        .first()
                        .map(|operation| operation.instance().text().to_owned())
                        .unwrap_or_else(|| "unknown service".to_owned());
                    return Err(NorthError::Usage {
                        message: format!(
                            "service '{service}' writes equipment '{name}', which is neither in the top-node inventory nor a mapped lower node"
                        ),
                    });
                }
            }
        }
        for name in preloaded_base.keys() {
            if !base_configs.contains_key(name) {
                working_configs.remove(name);
            }
        }
        Ok(plan)
    }

    /// Plans several classic service requests of the same schema as one cycle, optionally seeing
    /// candidate server configuration and candidate device configurations.
    async fn compute_service_batch_plan_with_context(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
        candidate_targets: &[(DeviceId, DataTree)],
    ) -> Result<
        (
            nos_services::cycle::PlanService,
            Option<nos_txn::transaction::PlanTransaction>,
            Arc<YangContext>,
            ServiceFreshness,
            ServiceLockGuard,
        ),
        NorthError,
    > {
        let (data, operations, prepared) = self
            .prepare_classic_group_inputs(requests, server_config_override, server_schema)
            .await?;
        let schema = Arc::clone(data.schema());
        let cycle = CycleServices::new(
            Arc::clone(&self.services_registry),
            Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
        );
        let keys = cycle
            .lock_keys(&data, &operations)
            .map_err(|e| NorthError::Service(Box::new(e)))?;
        let guard = self
            .lock_instances(&keys)
            .await
            .map_err(|e| NorthError::Service(Box::new(e)))?;
        let memory = self
            .memory_service()
            .map_err(|e| NorthError::Service(Box::new(e)))?;
        let candidate_map: BTreeMap<String, &DataTree> = candidate_targets
            .iter()
            .map(|(id, tree)| (id.as_str().to_owned(), tree))
            .collect();
        let mut base_configs = DevicesState::new();
        let mut working_configs = DevicesState::new();
        let mut freshness = ServiceFreshness::default();
        for (device, _) in candidate_targets {
            self.load_service_device_with_base(
                device.as_str(),
                &candidate_map,
                &mut base_configs,
                &mut working_configs,
                &mut freshness,
            )?;
        }
        let mut resource_overlay =
            self.prepare_resource_overlay_for_batch(server_config_override)?;
        let mut plan = self
            .compute_classic_group_on_configs(
                &data,
                &operations,
                &prepared,
                &candidate_map,
                &mut base_configs,
                &mut working_configs,
                &memory,
                &mut freshness,
                &mut resource_overlay,
            )
            .await?;
        self.finalize_resource_overlay_for_batch(&mut resource_overlay, server_config_override)?;
        resource_overlay.record_freshness(&mut freshness);
        let final_resource_annexes = resource_overlay
            .dirty_annexes()
            .map_err(resource_manager::rm_error_to_north)?;
        plan = plan.with_resource_annexes(final_resource_annexes);
        for (device, candidate) in candidate_targets {
            let name = device.as_str();
            let base = base_configs.get(name).ok_or_else(|| NorthError::Usage {
                message: format!("missing base config for candidate device {name}"),
            })?;
            plan.merge_device_candidate(name.to_owned(), base, candidate)
                .map_err(|e| NorthError::Service(Box::new(e)))?;
        }
        let transaction = if plan.targets().is_empty() {
            None
        } else {
            let mut stored = nos_services::memory::plan_annexes(&plan)
                .map_err(|e| NorthError::Service(Box::new(e)))?;
            if let Some(bytes) = server_config_override {
                Self::merge_service_annexes(
                    &mut stored,
                    &AnnexesService {
                        writes: vec![nos_services::memory::MemoryAnnex {
                            key: SERVER_CONFIG_ANNEX_KEY.to_owned(),
                            bytes: bytes.to_vec(),
                        }],
                        removals: Vec::new(),
                    },
                );
            }
            Some(
                cycle
                    .schedule(
                        &plan,
                        self,
                        &OptionsTransaction::new_items("nos-server", "service"),
                        &stored,
                    )
                    .map_err(|e| NorthError::Service(Box::new(e)))?,
            )
        };
        Ok((plan, transaction, schema, freshness, guard))
    }

    /// Plans several service requests as one cycle: one data view, one lock set, one plan and, when
    /// applied, one transaction.
    async fn compute_service_batch_plan(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
    ) -> Result<
        (
            nos_services::cycle::PlanService,
            Option<nos_txn::transaction::PlanTransaction>,
            Arc<YangContext>,
            ServiceFreshness,
            ServiceLockGuard,
        ),
        NorthError,
    > {
        self.compute_service_batch_plan_with_context(requests, None, None, &[])
            .await
    }

    /// The two-stage queue changes the lower nodes without writing their kept copy in the top store.
    /// A service plan is computed against that copy, so a node that a queued element touched is read
    /// again first, once the element has ended: otherwise a modification or a delete would be planned
    /// against a state that no longer exists.
    async fn refresh_lower_copies(
        &self,
        top: &Arc<crate::lsa_wiring::TopWiring>,
        names: &BTreeSet<String>,
    ) -> Result<(), NorthError> {
        for name in names {
            let Ok(device) = DeviceId::new(name) else {
                continue;
            };
            let Some(element) = self
                .lsa_dirty
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&device)
                .copied()
            else {
                continue;
            };
            match top
                .queue()
                .wait(
                    nos_txn::commit_queue::IdElement(element),
                    Some(Duration::from_secs(30)),
                )
                .await
            {
                Ok(nos_txn::lsa_queue::LsaWaitResult::Completed(_))
                | Err(nos_txn::lsa_queue::LsaError::UnknownElement { .. }) => {}
                Ok(nos_txn::lsa_queue::LsaWaitResult::TimedOut) => {
                    return Err(lsa_denial(
                        nos_north::errors::ErrorLabel::OperationFailed,
                        &format!(
                            "lower node {name} still has the queued element {element}: wait for it to end"
                        ),
                    ));
                }
                Err(error) => {
                    return Err(lsa_denial(
                        nos_north::errors::ErrorLabel::OperationFailed,
                        &describe_failure(&error),
                    ));
                }
            }
            self.sync_from_internal(&device, "lsa-refresh").await?;
            let mut dirty = self
                .lsa_dirty
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if dirty.get(&device) == Some(&element) {
                dirty.remove(&device);
            }
        }
        Ok(())
    }

    /// Splits mixed service requests into `(classic schema groups, nano requests)`, preserving order.
    fn partition_service_requests(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
    ) -> Result<
        (
            Vec<Vec<nos_north::commands::ServiceRequest>>,
            Vec<nos_north::commands::ServiceRequest>,
        ),
        NorthError,
    > {
        let mut classic_groups: Vec<(
            nos_yang::context::SchemaFingerprint,
            Vec<nos_north::commands::ServiceRequest>,
        )> = Vec::new();
        let mut nano_requests = Vec::new();
        for request in requests {
            if self.is_nano_servicepoint(service_request_point(request)) {
                nano_requests.push(request.clone());
                continue;
            }
            let fingerprint = self.request_schema(request)?.fingerprint();
            match classic_groups
                .iter_mut()
                .find(|(known, _)| *known == fingerprint)
            {
                Some((_, members)) => members.push(request.clone()),
                None => classic_groups.push((fingerprint, vec![request.clone()])),
            }
        }
        Ok((
            classic_groups
                .into_iter()
                .map(|(_, members)| members)
                .collect(),
            nano_requests,
        ))
    }

    /// Merges `source` annexes into `dest`, keeping the latest write/removal per key and sorting.
    fn merge_service_annexes(dest: &mut AnnexesService, source: &AnnexesService) {
        for annex in &source.writes {
            dest.removals.retain(|key| key != &annex.key);
            dest.writes.retain(|old| old.key != annex.key);
            dest.writes.push(annex.clone());
        }
        for key in &source.removals {
            dest.writes.retain(|old| old.key != *key);
            if !dest.removals.contains(key) {
                dest.removals.push(key.clone());
            }
        }
        dest.writes.sort_by(|a, b| a.key.cmp(&b.key));
        dest.removals.sort();
    }

    /// Preloads all inventory devices that have a profile/schema into `base_configs` and
    /// `working_configs` (seeded with `candidate_map`), so nano-service templates and callbacks
    /// see the full candidate device state.
    async fn preload_devices_for_nano(
        &self,
        candidate_map: &BTreeMap<String, &DataTree>,
        base_configs: &mut DevicesState,
        working_configs: &mut DevicesState,
        freshness: &mut ServiceFreshness,
    ) -> Result<(), NorthError> {
        for device in self.list_devices().await? {
            let name = device.id.as_str();
            if base_configs.contains_key(name) {
                continue;
            }
            let _ = self.load_service_device_with_base(
                name,
                candidate_map,
                base_configs,
                working_configs,
                freshness,
            );
        }
        Ok(())
    }

    /// Re-applies direct candidate device diffs on top of `working_configs` (so direct edits win on
    /// overlapping nodes while services retain them as pre-existing in FASTMAP memory) and computes
    /// the final net differences and target trees relative to `base_configs`.
    fn finalize_mixed_device_targets(
        &self,
        candidate_targets: &[(DeviceId, DataTree)],
        base_configs: &DevicesState,
        working_configs: &mut DevicesState,
    ) -> Result<(BTreeMap<String, nos_data::diff::Difference>, DevicesState), NorthError> {
        for (device, candidate) in candidate_targets {
            let name = device.as_str();
            let base = base_configs.get(name).ok_or_else(|| NorthError::Usage {
                message: format!("missing base config for candidate device {name}"),
            })?;
            let direct_diff =
                nos_data::diff::diff(base, candidate).map_err(|e| NorthError::Data(Box::new(e)))?;
            let mut combined = working_configs
                .get(name)
                .cloned()
                .unwrap_or_else(|| candidate.clone());
            nos_data::merge::apply_edition(
                &mut combined,
                &direct_diff.in_revision(nos_data::merge::Deletion::Remove),
                nos_data::merge::DefaultOperation::Merge,
            )
            .map_err(|e| NorthError::Data(Box::new(e)))?;
            working_configs.insert(name.to_owned(), combined);
        }
        let mut final_differences = BTreeMap::new();
        let mut final_targets = DevicesState::new();
        for (name, after) in working_configs.iter() {
            let empty_tree;
            let base = if let Some(base) = base_configs.get(name) {
                base
            } else {
                empty_tree = DataTree::new(Arc::clone(after.schema()));
                &empty_tree
            };
            let difference =
                nos_data::diff::diff(base, after).map_err(|e| NorthError::Data(Box::new(e)))?;
            if !difference.is_empty() {
                final_differences.insert(name.clone(), difference);
                final_targets.insert(name.clone(), after.clone());
            }
        }
        Ok((final_differences, final_targets))
    }

    /// Computes the validated final per-device differences and target trees of a mixed commit
    /// without mutating any store, device, or engine state.
    async fn compute_mixed_preview_parts(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
        candidate_targets: &[(DeviceId, DataTree)],
    ) -> Result<
        (
            BTreeMap<String, nos_data::diff::Difference>,
            DevicesState,
            bool,
            String,
            bool,
        ),
        NorthError,
    > {
        let (classic_groups, nano_requests) = self.partition_service_requests(requests)?;
        let candidate_map: BTreeMap<String, &DataTree> = candidate_targets
            .iter()
            .map(|(id, tree)| (id.as_str().to_owned(), tree))
            .collect();
        let mut base_configs = DevicesState::new();
        let mut working_configs = DevicesState::new();
        let mut freshness = ServiceFreshness::default();
        for (device, _) in candidate_targets {
            self.load_service_device_with_base(
                device.as_str(),
                &candidate_map,
                &mut base_configs,
                &mut working_configs,
                &mut freshness,
            )?;
        }

        let mut classic_memory_modified = false;
        let mut resource_overlay =
            self.prepare_resource_overlay_for_batch(server_config_override)?;
        if !classic_groups.is_empty() {
            let mut running_memory = self
                .memory_service()
                .map_err(|e| NorthError::Service(Box::new(e)))?;
            for group in &classic_groups {
                let (data, operations, prepared) = self
                    .prepare_classic_group_inputs(group, server_config_override, server_schema)
                    .await?;
                let plan = self
                    .compute_classic_group_on_configs(
                        &data,
                        &operations,
                        &prepared,
                        &candidate_map,
                        &mut base_configs,
                        &mut working_configs,
                        &running_memory,
                        &mut freshness,
                        &mut resource_overlay,
                    )
                    .await?;
                classic_memory_modified |= plan.memory_modified();
                running_memory = plan.memory_after().clone();
                for (name, tree) in plan.targets() {
                    working_configs.insert(name.clone(), tree.clone());
                }
            }
        }
        self.finalize_resource_overlay_for_batch(&mut resource_overlay, server_config_override)?;
        let dirty_resources = resource_overlay
            .dirty_annexes()
            .map_err(resource_manager::rm_error_to_north)?;
        classic_memory_modified |= !dirty_resources.is_empty();

        let mut nano_text = String::new();
        if !nano_requests.is_empty() {
            self.preload_devices_for_nano(
                &candidate_map,
                &mut base_configs,
                &mut working_configs,
                &mut freshness,
            )
            .await?;
            for request in &nano_requests {
                let point = service_request_point(request);
                let schema = self.request_schema(request)?;
                let (instance, data, is_delete, _) = self
                    .nano_request_instance(request, &schema, server_config_override, server_schema)
                    .await?;
                let outcome = self
                    .with_nano_engine(|engine| {
                        if is_delete {
                            engine.delete(&instance, &data, &mut working_configs, true)
                        } else {
                            engine.create_or_update(
                                &instance,
                                point,
                                &data,
                                &mut working_configs,
                                true,
                            )
                        }
                    })
                    .ok_or_else(|| NorthError::Usage {
                        message: format!("nano-service engine unavailable for {point}"),
                    })?
                    .map_err(|e| NorthError::Service(Box::new(e)))?;
                nano_text.push_str(&outcome.render_dry_run());
                for (name, tree) in outcome.targets {
                    working_configs.insert(name, tree);
                }
            }
        }

        let (final_differences, final_targets) = self.finalize_mixed_device_targets(
            candidate_targets,
            &base_configs,
            &mut working_configs,
        )?;
        let service_context = requests
            .iter()
            .map(|request| match request {
                nos_north::commands::ServiceRequest::Create { point, data_xml } => {
                    let key = self
                        .request_schema(request)
                        .ok()
                        .and_then(|schema| {
                            nos_data::codec_xml::decoder_xml(
                                &schema,
                                data_xml.as_bytes(),
                                &nos_data::codec_xml::DecodingOptions::default(),
                            )
                            .ok()
                        })
                        .and_then(|tree| first_list_instance_key(&tree));
                    key.map_or_else(
                        || format!("{point} (new instance)"),
                        |key| format!("{point} instance {key}"),
                    )
                }
                nos_north::commands::ServiceRequest::Modify { point, key, .. }
                | nos_north::commands::ServiceRequest::Delete { point, key }
                | nos_north::commands::ServiceRequest::Redeploy { point, key } => {
                    format!("{point} instance {key}")
                }
            })
            .collect::<Vec<_>>();
        for (device, target) in &final_targets {
            let module_prefixes = target
                .schema()
                .modules_ref()
                .iter()
                .map(|module| (module.name.clone(), module.path_prefix.clone()))
                .collect::<BTreeMap<_, _>>();
            nos_data::validation::validate_complete(
                target,
                &nos_data::validation::OptionsValidationComplete::default(),
            )
            .map_err(|report| {
                let error = device_validation_error(
                    device,
                    &report,
                    &service_context,
                    &module_prefixes,
                );
                tracing::warn!(device = %device, errors = %error, "device configuration validation refused");
                error
            })?;
        }

        Ok((
            final_differences,
            final_targets,
            classic_memory_modified,
            nano_text,
            !nano_requests.is_empty(),
        ))
    }

    /// Computes structured per-device [`Plan`]s for all equipment touched by a mixed service
    /// commit without mutating store or engine state.
    pub(super) async fn preview_mixed_device_plans(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
        candidate_targets: &[(DeviceId, DataTree)],
    ) -> Result<Vec<Plan>, NorthError> {
        let (_, final_targets, _, _, _) = self
            .compute_mixed_preview_parts(
                requests,
                server_config_override,
                server_schema,
                candidate_targets,
            )
            .await?;
        let mut plans = Vec::with_capacity(final_targets.len());
        for (name, target) in final_targets {
            let id = DeviceId::new(&name).map_err(|e| NorthError::Usage {
                message: e.to_string(),
            })?;
            let plan = self
                .compute_plan(&id, ModificationTarget::Wanted(target))
                .await?;
            if !plan.is_empty() {
                plans.push(plan);
            }
        }
        Ok(plans)
    }

    /// Computes a dry-run preview of a mixed commit (classic services, nano-services, server
    /// configuration, and direct device edits) without mutating any store, device, or engine state.
    pub(super) async fn preview_mixed_commit(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
        candidate_targets: &[(DeviceId, DataTree)],
    ) -> Result<(String, bool, Vec<DeviceId>), NorthError> {
        let (final_differences, final_targets, classic_memory_modified, nano_text, has_nano) = self
            .compute_mixed_preview_parts(
                requests,
                server_config_override,
                server_schema,
                candidate_targets,
            )
            .await?;

        let touched_devices = final_targets
            .keys()
            .map(|name| {
                DeviceId::new(name).map_err(|e| NorthError::Usage {
                    message: e.to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let preview_plan = nos_services::cycle::PlanService::from_parts(
            Vec::new(),
            final_differences,
            final_targets,
            ServiceMemory::new_value(),
            classic_memory_modified,
            Vec::new(),
            BTreeMap::new(),
        );
        let mut text = String::new();
        if !nano_text.is_empty() {
            text.push_str(&nano_text);
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
        if !preview_plan.is_empty() || (nano_text.is_empty() && server_config_override.is_none()) {
            let diff_text = make_preview(
                &preview_plan,
                None,
                nos_services::preview::PreviewFormat::Diff,
                &PreviewOptions {
                    with_meta_data: false,
                },
            )
            .map_err(|e| NorthError::Service(Box::new(e)))?;
            let diff_text = preview_mask::mask_service_text(
                diff_text,
                &preview_plan,
                None,
                &SchemasFromServer { server: self },
            );
            text.push_str(&diff_text);
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
        if server_config_override.is_some() {
            text.push_str("server configuration will change\n");
        }
        let empty = preview_plan.is_empty()
            && !classic_memory_modified
            && !has_nano
            && server_config_override.is_none();
        Ok((text, empty, touched_devices))
    }

    /// Applies a mixed commit (classic services, nano-services, server configuration, and direct
    /// device edits) in a single atomic `nos-txn` transaction. Any failure leaves devices, store,
    /// classic service memory, and nano-service engine completely untouched.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn apply_mixed_commit(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
        server_config_override: Option<&[u8]>,
        server_schema: Option<&Arc<YangContext>>,
        extra_annexes: &AnnexesService,
        candidate_targets: &[(DeviceId, DataTree)],
    ) -> Result<nos_north::commands::ServiceReport, NorthError> {
        let kicker_before = if server_config_override.is_some() {
            self.running_server_kicker_tree().ok()
        } else {
            None
        };
        let (classic_groups, nano_requests) = self.partition_service_requests(requests)?;
        let operational_schema = if !requests.is_empty() {
            server_schema.cloned().or_else(|| {
                self.kicker_schema
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            })
        } else {
            None
        };
        let operational_before = operational_schema
            .as_ref()
            .map(|schema| self.operational_state_tree(schema))
            .transpose()?;
        let candidate_map: BTreeMap<String, &DataTree> = candidate_targets
            .iter()
            .map(|(id, tree)| (id.as_str().to_owned(), tree))
            .collect();

        // Prepare classic group inputs and lock all classic instances in sorted order before
        // reading service memory or device copies.
        let cycle = CycleServices::new(
            Arc::clone(&self.services_registry),
            Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
        );
        let mut prepared_classic = Vec::with_capacity(classic_groups.len());
        let mut all_lock_keys = BTreeSet::new();
        for group in &classic_groups {
            let (data, operations, prepared) = self
                .prepare_classic_group_inputs(group, server_config_override, server_schema)
                .await?;
            let keys = cycle
                .lock_keys(&data, &operations)
                .map_err(|e| NorthError::Service(Box::new(e)))?;
            all_lock_keys.extend(keys);
            prepared_classic.push((data, operations, prepared));
        }
        let _guard = if !all_lock_keys.is_empty() {
            let keys: Vec<String> = all_lock_keys.into_iter().collect();
            Some(
                self.lock_instances(&keys)
                    .await
                    .map_err(|e| NorthError::Service(Box::new(e)))?,
            )
        } else {
            None
        };

        let mut base_configs = DevicesState::new();
        let mut working_configs = DevicesState::new();
        let mut freshness = ServiceFreshness::default();
        for (device, _) in candidate_targets {
            self.load_service_device_with_base(
                device.as_str(),
                &candidate_map,
                &mut base_configs,
                &mut working_configs,
                &mut freshness,
            )?;
        }

        let mut combined_annexes = AnnexesService::default();
        let mut classic_plans = Vec::with_capacity(prepared_classic.len());
        let mut final_classic_memory = None;
        let mut resource_overlay =
            self.prepare_resource_overlay_for_batch(server_config_override)?;
        if !prepared_classic.is_empty() {
            let mut running_memory = self
                .memory_service()
                .map_err(|e| NorthError::Service(Box::new(e)))?;
            for (data, operations, prepared) in &prepared_classic {
                let plan = self
                    .compute_classic_group_on_configs(
                        data,
                        operations,
                        prepared,
                        &candidate_map,
                        &mut base_configs,
                        &mut working_configs,
                        &running_memory,
                        &mut freshness,
                        &mut resource_overlay,
                    )
                    .await?;
                let group_annexes = nos_services::memory::plan_annexes(&plan)
                    .map_err(|e| NorthError::Service(Box::new(e)))?;
                Self::merge_service_annexes(&mut combined_annexes, &group_annexes);
                running_memory = plan.memory_after().clone();
                for (name, tree) in plan.targets() {
                    working_configs.insert(name.clone(), tree.clone());
                }
                classic_plans.push(plan);
            }
            final_classic_memory = Some(running_memory);
        }
        self.finalize_resource_overlay_for_batch(&mut resource_overlay, server_config_override)?;
        resource_overlay.record_freshness(&mut freshness);
        let final_resource_annexes = resource_overlay
            .dirty_annexes()
            .map_err(resource_manager::rm_error_to_north)?;
        Self::merge_service_annexes(&mut combined_annexes, &final_resource_annexes);

        // Snapshot nano engine before mutating so any failure below restores it atomically.
        let mut nano_snapshot = if !nano_requests.is_empty() {
            self.preload_devices_for_nano(
                &candidate_map,
                &mut base_configs,
                &mut working_configs,
                &mut freshness,
            )
            .await?;
            self.with_nano_engine(|engine| engine.snapshot())
        } else {
            None
        };
        let restore_nano = |snapshot: &mut Option<nos_services::nano::NanoEngineSnapshot>| {
            if let Some(snap) = snapshot.take() {
                let _ = self.with_nano_engine(|engine| engine.restore(snap));
            }
        };

        if !nano_requests.is_empty() {
            for request in &nano_requests {
                let point = service_request_point(request);
                let schema = match self.request_schema(request) {
                    Ok(schema) => schema,
                    Err(error) => {
                        restore_nano(&mut nano_snapshot);
                        return Err(error);
                    }
                };
                let (instance, data, is_delete, instance_xml) = match self
                    .nano_request_instance(request, &schema, server_config_override, server_schema)
                    .await
                {
                    Ok(v) => v,
                    Err(error) => {
                        restore_nano(&mut nano_snapshot);
                        return Err(error);
                    }
                };
                let data_key = format!("{DATA_ANNEX_PREFIX}{}", instance.text());
                match self.store.commit_number_annex(&data_key) {
                    Ok(ver) => {
                        freshness.annexes.insert(data_key.clone(), ver);
                    }
                    Err(error) => {
                        restore_nano(&mut nano_snapshot);
                        return Err(NorthError::Storage(Box::new(error)));
                    }
                }
                let eval_result = self
                    .with_nano_engine(|engine| {
                        if is_delete {
                            engine.delete(&instance, &data, &mut working_configs, false)
                        } else {
                            engine.create_or_update(
                                &instance,
                                point,
                                &data,
                                &mut working_configs,
                                false,
                            )
                        }
                    })
                    .ok_or_else(|| NorthError::Usage {
                        message: format!("nano-service engine unavailable for {point}"),
                    });
                match eval_result {
                    Ok(Ok(_outcome)) => {
                        let nano_annex = if is_delete {
                            AnnexesService {
                                writes: Vec::new(),
                                removals: vec![data_key],
                            }
                        } else if let Some(xml) = instance_xml {
                            AnnexesService {
                                writes: vec![nos_services::memory::MemoryAnnex {
                                    key: data_key,
                                    bytes: xml.into_bytes(),
                                }],
                                removals: Vec::new(),
                            }
                        } else {
                            AnnexesService::default()
                        };
                        Self::merge_service_annexes(&mut combined_annexes, &nano_annex);
                    }
                    Ok(Err(error)) => {
                        restore_nano(&mut nano_snapshot);
                        return Err(NorthError::Service(Box::new(error)));
                    }
                    Err(error) => {
                        restore_nano(&mut nano_snapshot);
                        return Err(error);
                    }
                }
            }
        }

        let (_, final_targets) = match self.finalize_mixed_device_targets(
            candidate_targets,
            &base_configs,
            &mut working_configs,
        ) {
            Ok(res) => res,
            Err(error) => {
                restore_nano(&mut nano_snapshot);
                return Err(error);
            }
        };

        if let Some(bytes) = server_config_override {
            match self.store.commit_number_annex(SERVER_CONFIG_ANNEX_KEY) {
                Ok(ver) => {
                    freshness
                        .annexes
                        .insert(SERVER_CONFIG_ANNEX_KEY.to_owned(), ver);
                }
                Err(error) => {
                    restore_nano(&mut nano_snapshot);
                    return Err(NorthError::Storage(Box::new(error)));
                }
            }
            Self::merge_service_annexes(
                &mut combined_annexes,
                &AnnexesService {
                    writes: vec![nos_services::memory::MemoryAnnex {
                        key: SERVER_CONFIG_ANNEX_KEY.to_owned(),
                        bytes: bytes.to_vec(),
                    }],
                    removals: Vec::new(),
                },
            );
        }
        Self::merge_service_annexes(&mut combined_annexes, extra_annexes);

        if final_targets.is_empty() && combined_annexes.is_empty() {
            if let Some(memory) = final_classic_memory {
                *self
                    .memory_services
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(memory);
            }
            for plan in &classic_plans {
                for operation in plan.operations() {
                    match operation {
                        OperationService::Create { instance, point }
                        | OperationService::Modify { instance, point } => {
                            self.services_registry
                                .notify_committed(Some(point), instance, false);
                        }
                        OperationService::Delete { instance } => {
                            self.services_registry
                                .notify_committed(None, instance, true);
                        }
                    }
                }
            }
            return Ok(nos_north::commands::ServiceReport {
                version: None,
                devices: Vec::new(),
            });
        }

        let mut transaction = Transaction::new_value();
        for (name, target) in &final_targets {
            let device = match DeviceId::new(name) {
                Ok(id) => id,
                Err(error) => {
                    restore_nano(&mut nano_snapshot);
                    return Err(NorthError::Service(Box::new(
                        nos_services::errors::ServiceError::InvalidDevice {
                            device: name.clone(),
                            reason: error.to_string(),
                        },
                    )));
                }
            };
            if let Err(error) =
                transaction.modify(device, ModificationTarget::Wanted(target.clone()))
            {
                restore_nano(&mut nano_snapshot);
                return Err(NorthError::Service(Box::new(
                    nos_services::errors::ServiceError::Transaction(Box::new(error)),
                )));
            }
        }
        for annex in &combined_annexes.writes {
            transaction.write_annex(&annex.key, annex.bytes.clone());
        }
        for key in &combined_annexes.removals {
            transaction.remove_annex(key);
        }

        let mut options = OptionsTransaction {
            fingerprint_expected: fingerprint,
            ..OptionsTransaction::new_items(author, message)
        };
        let report_result = if final_targets.is_empty() {
            self.write_annex_only(transaction.id(), &options, &combined_annexes, &freshness)
                .await
        } else {
            match self.schedule(&transaction, &options, &combined_annexes) {
                Ok(plan_tx) => {
                    if options.fingerprint_expected.is_none() {
                        options.fingerprint_expected = Some(plan_tx.fingerprint);
                    }
                    self.apply(
                        &transaction,
                        &plan_tx,
                        &options,
                        &combined_annexes,
                        &freshness,
                    )
                    .await
                }
                Err(error) => Err(nos_services::errors::ServiceError::Transaction(Box::new(
                    error,
                ))),
            }
        };

        let report = match report_result {
            Ok(report) => report,
            Err(error) => {
                restore_nano(&mut nano_snapshot);
                *self
                    .memory_services
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                return Err(NorthError::Service(Box::new(error)));
            }
        };

        if let Some(memory) = final_classic_memory {
            *self
                .memory_services
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(memory);
        }
        for plan in &classic_plans {
            for operation in plan.operations() {
                match operation {
                    OperationService::Create { instance, point }
                    | OperationService::Modify { instance, point } => {
                        self.services_registry
                            .notify_committed(Some(point), instance, false);
                    }
                    OperationService::Delete { instance } => {
                        self.services_registry
                            .notify_committed(None, instance, true);
                    }
                }
            }
        }
        let version = match &report.outcome {
            nos_txn::transaction::TransactionResult::WasApplied { version } => Some(*version),
            _ => None,
        };
        if version.is_some()
            && let Ok(kicker_config) = self.running_server_kicker_tree()
        {
            if let Some(before) = kicker_before {
                self.dispatch_data_kickers(
                    &kicker_config,
                    &before,
                    &kicker_config,
                    transaction.id().to_string(),
                )
                .await;
            }
            for (name, after) in &final_targets {
                if let Some(before) = base_configs.get(name) {
                    self.dispatch_data_kickers(
                        &kicker_config,
                        before,
                        after,
                        transaction.id().to_string(),
                    )
                    .await;
                }
            }
        }
        if version.is_some()
            && let (Some(before), Some(schema)) = (operational_before, operational_schema.as_ref())
            && let Ok(after) = self.operational_state_tree(schema)
        {
            self.publish_operational_changes(&before, &after, transaction.id().to_string());
        }
        Ok(nos_north::commands::ServiceReport {
            version,
            devices: report.devices,
        })
    }

    fn running_server_kicker_tree(&self) -> Result<DataTree, String> {
        let schema = self
            .kicker_schema
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| "northbound kicker schema is not attached".to_owned())?;
        let mut tree = DataTree::new(schema.clone());
        let Some(bytes) = self
            .store
            .read_annex(SERVER_CONFIG_ANNEX_KEY)
            .map_err(|error| error.to_string())?
        else {
            return Ok(tree);
        };
        let text = String::from_utf8(bytes).map_err(|error| error.to_string())?;
        if !text.trim().is_empty() {
            let envelope =
                format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{text}</data>");
            tree = nos_data::codec_xml::decoder_xml(
                &schema,
                envelope.as_bytes(),
                &nos_data::codec_xml::DecodingOptions::default(),
            )
            .map_err(|error| error.to_string())?;
        }
        Ok(tree)
    }

    async fn dispatch_notification_kickers(
        &self,
        device: &DeviceId,
        sequence: u64,
        _kind: &str,
        payload_json: &str,
    ) {
        let Some((module, name)) = crate::kickers::notification_name(payload_json) else {
            return;
        };
        let Ok((record, ref profile)) = self.device_and_profile(device) else {
            return;
        };
        let Ok(schema) = self.obtain_or_rebuild_schema(&record, profile) else {
            return;
        };
        let notification = match crate::kickers::NotificationContent::decode(&schema, payload_json)
        {
            Ok(notification) => notification,
            Err(_) => return,
        };
        let Ok(config) = self.running_server_kicker_tree() else {
            tracing::warn!("cannot read configuration for notification kickers");
            return;
        };
        let configured = match crate::kickers::configured_notification_kickers(&config) {
            Ok(configured) => configured,
            Err(_) => {
                tracing::warn!("cannot read configured notification kickers");
                return;
            }
        };
        let path = format!("/{module}:{name}");
        let invocations = configured
            .iter()
            .filter(|kicker| notification.matches(&kicker.selector_expr))
            .map(|kicker| {
                (
                    0,
                    crate::kickers::notification_invocation(
                        kicker,
                        path.clone(),
                        sequence.to_string(),
                    ),
                )
            })
            .collect();
        let bridge = self
            .bridge_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(bridge) = bridge {
            crate::kickers::run_actions(&bridge, invocations).await;
        } else if !invocations.is_empty() {
            tracing::warn!(
                "notification kicker actions are configured but no Python bridge is attached"
            );
        }
    }

    async fn dispatch_data_kickers(
        &self,
        kicker_config: &DataTree,
        before: &DataTree,
        after: &DataTree,
        tid: String,
    ) {
        let invocations = data_kicker_invocations(kicker_config, before, after, tid);
        let bridge = self
            .bridge_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(bridge) = bridge {
            crate::kickers::run_actions(&bridge, invocations).await;
        } else if !invocations.is_empty() {
            tracing::warn!("data kicker actions are configured but no Python bridge is attached");
        }
        self.advance_nano_services_after_commit(kicker_config, before, after)
            .await;
    }

    /// Runs reactive nano-service advancement (`on_data_commit`) and drains queued post-actions
    /// (`process_side_effects`, when an executor is attached) after a committed data change.
    async fn advance_nano_services_after_commit(
        &self,
        kicker_config: &DataTree,
        before: &DataTree,
        after: &DataTree,
    ) {
        use std::sync::atomic::Ordering;

        struct ReentrancyGuard<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for ReentrancyGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }

        const MAX_SIDE_EFFECT_ROUNDS: usize = 8;

        let active_instances = match self.with_nano_engine(|engine| {
            let active = engine.active_instances();
            if active.is_empty() && engine.zombies().is_empty() {
                None
            } else {
                Some(active)
            }
        }) {
            Some(Some(active)) => active,
            _ => return,
        };

        if self
            .nano_reactive_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _guard = ReentrancyGuard(&self.nano_reactive_in_progress);

        let difference = if before.schema().fingerprint() == after.schema().fingerprint() {
            match nos_data::diff::diff(before, after) {
                Ok(diff) => Some(diff),
                Err(error) => {
                    tracing::warn!(%error, "nano-service reactive diff failed");
                    return;
                }
            }
        } else {
            None
        };

        let mut data = kicker_config.clone();
        for inst in &active_instances {
            let data_key = format!("{DATA_ANNEX_PREFIX}{}", inst.text());
            if let Ok(Some(bytes)) = self.store.read_annex(&data_key)
                && let Ok(xml) = String::from_utf8(bytes)
                && let Ok(inst_tree) = self.load_service_data(&xml, data.schema())
            {
                let _ = merge_tree_contents(&mut data, &inst_tree);
            }
        }

        let mut base_configs = DevicesState::new();
        let mut working_configs = DevicesState::new();
        let mut freshness = ServiceFreshness::default();
        if let Err(error) = self
            .preload_devices_for_nano(
                &BTreeMap::new(),
                &mut base_configs,
                &mut working_configs,
                &mut freshness,
            )
            .await
        {
            tracing::warn!(%error, "failed to preload device configs for nano reactive re-deploy");
            return;
        }

        let executor = self
            .nano_post_action_executor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        self.with_nano_engine(|engine| {
            if let Some(diff) = difference.as_ref()
                && let Err(error) = engine.on_data_commit(&data, diff, &mut working_configs)
            {
                tracing::warn!(%error, "nano-service reactive on_data_commit failed");
            }
            if let Some(exec) = executor.as_deref() {
                for _ in 0..MAX_SIDE_EFFECT_ROUNDS {
                    match engine.process_side_effects(exec, &data, &mut working_configs) {
                        Ok((outcomes, _)) => {
                            if outcomes.is_empty() {
                                break;
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%error, "nano-service process_side_effects failed");
                            break;
                        }
                    }
                }
            }
        });

        let mut targets = Vec::new();
        for (name, after_cfg) in &working_configs {
            let empty_tree;
            let base = if let Some(base) = base_configs.get(name) {
                base
            } else {
                empty_tree = DataTree::new(Arc::clone(after_cfg.schema()));
                &empty_tree
            };
            if let Ok(dev_diff) = nos_data::diff::diff(base, after_cfg)
                && !dev_diff.is_empty()
                && let Ok(device_id) = DeviceId::new(name)
            {
                targets.push((device_id, ModificationTarget::Wanted(after_cfg.clone())));
            }
        }
        if !targets.is_empty() {
            match self
                .schedule_transaction_with_annexes(targets, None, None, &[])
                .await
            {
                Ok(tx) => {
                    if let Err(error) = self
                        .apply_transaction(
                            &tx,
                            Some(tx.fingerprint),
                            "nano reactive-re-deploy",
                            "nos-nano-reactive",
                        )
                        .await
                    {
                        tracing::warn!(%error, "nano reactive device transaction failed");
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "failed to schedule nano reactive device transaction");
                }
            }
        }
    }

    fn operational_state_tree(&self, schema: &Arc<YangContext>) -> Result<DataTree, NorthError> {
        let mut tree = DataTree::new(Arc::clone(schema));
        self.write_nano_operational_state(&mut tree)?;
        let rm_state = self.project_resource_pools_state(schema)?;
        merge_tree_contents(&mut tree, &rm_state)
            .map_err(|error| NorthError::Data(Box::new(error)))?;
        let inventory = Inventory::on(&self.store);
        let devices = inventory
            .list_entries()
            .map_err(|error| NorthError::Device(Box::new(error)))?
            .into_iter()
            .filter_map(|device| {
                self.ned_warning_text(&device.id)
                    .map(|warning| (device.id, warning))
            })
            .collect::<Vec<_>>();
        let device_state = operational_device_state_tree(schema, &devices)?;
        merge_tree_contents(&mut tree, &device_state)
            .map_err(|error| NorthError::Data(Box::new(error)))?;
        if schema.node("/nos-alarmes-compat:alarms").is_ok() {
            let snapshot = self
                .table_alarms
                .snapshot()
                .map_err(|_error| unconnected_operation_error("alarm state is unavailable"))?;
            let alarm_state = operational_alarm_tree(schema, &snapshot.alarms)
                .map_err(|error| NorthError::Data(Box::new(error)))?;
            merge_tree_contents(&mut tree, &alarm_state)
                .map_err(|error| NorthError::Data(Box::new(error)))?;
        }
        if let Some(overlay) = self
            .operational_data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|overlay| overlay.schema().fingerprint() == schema.fingerprint())
        {
            merge_tree_contents(&mut tree, overlay)
                .map_err(|error| NorthError::Data(Box::new(error)))?;
        }
        for path in self
            .operational_deleted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            if tree.obtain(path).is_some() {
                tree.delete(path)
                    .map_err(|error| NorthError::Data(Box::new(error)))?;
            }
        }
        Ok(tree)
    }

    fn operational_kicker_invocations(
        &self,
        kicker_config: &DataTree,
        before: &DataTree,
        after: &DataTree,
        tid: String,
    ) -> Vec<(i32, crate::kickers::KickerInvocation)> {
        data_kicker_invocations(kicker_config, before, after, tid)
    }

    fn publish_operational_changes(&self, before: &DataTree, after: &DataTree, tid: String) {
        let Ok(changes) = cdb_changes_from_operational_trees(before, after) else {
            tracing::warn!("cannot compare server operational state for CDB subscribers");
            return;
        };
        if changes.is_empty() {
            return;
        }
        if let Some(bridge) = self
            .bridge_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            tokio::spawn(async move {
                bridge.notify_cdb_changes(changes, true).await;
            });
        }
        let Ok(kicker_config) = self.running_server_kicker_tree() else {
            return;
        };
        let invocations = self.operational_kicker_invocations(&kicker_config, before, after, tid);
        if invocations.is_empty() {
            return;
        }
        let bridge = self
            .bridge_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(bridge) = bridge {
            tokio::spawn(async move {
                crate::kickers::run_actions(&bridge, invocations).await;
            });
        }
    }

    async fn apply_plan_service(
        &self,
        request: &nos_north::commands::ServiceRequest,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> Result<nos_north::commands::ServiceReport, NorthError> {
        self.apply_plan_service_batch(std::slice::from_ref(request), fingerprint, message, author)
            .await
    }

    /// Plans and applies several service requests as one atomic transaction: either every instance
    /// is written (devices, FASTMAP memory, instance data) or none is.
    async fn apply_plan_service_batch(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> Result<nos_north::commands::ServiceReport, NorthError> {
        self.apply_mixed_commit(
            requests,
            fingerprint,
            message,
            author,
            None,
            None,
            &AnnexesService::default(),
            &[],
        )
        .await
    }

    async fn verify_internal_service_sync(
        &self,
        point: &str,
        key: &str,
    ) -> Result<nos_services::redeployment::ServiceSyncState, NorthError> {
        let _implementation = self
            .services_registry
            .obtain(point)
            .map_err(|e| NorthError::Service(Box::new(e)))?;
        let memory = self
            .memory_service()
            .map_err(|e| NorthError::Service(Box::new(e)))?;
        let instance = memory
            .instances()
            .into_iter()
            .find(|id| {
                self.point_instance(id).as_deref() == Some(point)
                    && id
                        .path()
                        .ok()
                        .is_some_and(|path| instance_key_matches(&path, key))
            })
            .ok_or_else(|| NorthError::Usage {
                message: "unknown service instance".to_owned(),
            })?;
        let point_schema = self.point_instance(&instance);
        if point_schema.as_deref() != Some(point) {
            return Err(NorthError::Usage {
                message: format!("the instance service point does not match {point}"),
            });
        }
        let schema = self
            .schema_service(point)
            .ok_or_else(|| NorthError::Usage {
                message: format!("no schema loaded for service point {point}"),
            })?;
        let data_key = format!("service_donnees/{}", instance.text());
        let xml = self
            .store
            .read_annex(&data_key)
            .map_err(|e| NorthError::Storage(Box::new(e)))?
            .ok_or_else(|| NorthError::Usage {
                message: "instance data missing".to_owned(),
            })?;
        let xml = String::from_utf8(xml).map_err(|e| NorthError::Usage {
            message: e.to_string(),
        })?;
        let data = self
            .load_service_data(&xml, &schema)
            .map_err(|e| NorthError::Service(Box::new(e)))?;
        let mut real_values = DevicesState::new();
        for device in memory
            .device_instances(&instance)
            .map_err(|e| NorthError::Service(Box::new(e)))?
        {
            let id = DeviceId::new(&device).map_err(|e| NorthError::Usage {
                message: e.to_string(),
            })?;
            let (record, ref profile) = self.device_and_profile(&id).map_err(NorthError::Device)?;
            let schema_device = self
                .obtain_or_rebuild_schema(&record, profile)
                .map_err(NorthError::Device)?;
            let target = self.resolve_device_ssh_target(&record, None)?;
            let connector = NetconfConnector::per_profile(
                self.profile_for_device(&record, profile)
                    .map_err(NorthError::Device)?,
            );
            let connection_duration = profile.timeouts.connection;
            let mut session =
                tokio::time::timeout(connection_duration, connector.open(&target, None))
                    .await
                    .map_err(|_| {
                        NorthError::Device(Box::new(DeviceError::from_connection(
                            id.clone(),
                            nos_connect::errors::ConnectionError::TimeoutExceeded {
                                operation: "connexion".to_owned(),
                                duration: connection_duration,
                            },
                        )))
                    })?
                    .map_err(|e| {
                        NorthError::Device(Box::new(DeviceError::from_connection(id.clone(), e)))
                    })?;
            let settings = match session.settings() {
                Some(settings) => settings.clone(),
                None => record
                    .offline_settings(profile)
                    .map_err(|e| NorthError::Device(Box::new(e)))?,
            };
            let read_timeout = profile.timeouts.response;
            let outcome = tokio::time::timeout(
                read_timeout,
                nos_devices::sync::read_device_config(&id, &mut session, &settings, &schema_device),
            )
            .await
            .map_err(|_| {
                NorthError::Device(Box::new(DeviceError::from_connection(
                    id.clone(),
                    nos_connect::errors::ConnectionError::TimeoutExceeded {
                        operation: "get-config".to_owned(),
                        duration: read_timeout,
                    },
                )))
            })?
            .map_err(|e| NorthError::Device(Box::new(e)));
            let close_timeout = profile.timeouts.response;
            let closing = tokio::time::timeout(close_timeout, session.close()).await;
            if outcome.is_ok() {
                match closing {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        return Err(NorthError::Device(Box::new(DeviceError::from_connection(
                            id, e,
                        ))));
                    }
                    Err(_) => {
                        return Err(NorthError::Device(Box::new(DeviceError::from_connection(
                            id,
                            nos_connect::errors::ConnectionError::TimeoutExceeded {
                                operation: "close-session".to_owned(),
                                duration: close_timeout,
                            },
                        ))));
                    }
                }
            }
            real_values.insert(device, outcome?);
        }
        let configs = real_values.clone();
        let operations = [];
        let entry = CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        };
        let cycle = CycleServices::new(
            Arc::clone(&self.services_registry),
            Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
        );
        nos_services::redeployment::verify_sync(&cycle, &entry, &real_values, &instance)
            .map_err(|e| NorthError::Service(Box::new(e)))
    }
}

/// Validates every `<profile>/profil.yaml` inside `directory`, returning an error naming the
/// first broken profile file if any fails validation. Community policy is not enforced here.
pub fn verify_server_profiles_directory(directory: &std::path::Path) -> Result<()> {
    if !directory.is_dir() {
        return Ok(());
    }
    let empty = std::collections::BTreeMap::new();
    let inspected = inspect_server_profiles_with_levels(directory, true, &empty)?;
    if let Some((path, reason)) = inspected.invalid.into_iter().next() {
        anyhow::bail!(
            "invalid device profile {} : {reason}",
            path.join("profil.yaml").display()
        );
    }
    Ok(())
}

struct LoadedProfiles {
    registry: ProfileRegistry,
    rejected: std::collections::BTreeMap<String, String>,
    invalid: std::collections::BTreeMap<PathBuf, String>,
}

#[cfg(test)]
fn load_server_profiles_with_levels(
    directory: &std::path::Path,
    admit_community_profiles: bool,
    support_levels: &std::collections::BTreeMap<String, String>,
) -> Result<ProfileRegistry> {
    inspect_server_profiles_with_levels(directory, admit_community_profiles, support_levels)
        .map(|loaded| loaded.registry)
}

fn inspect_server_profiles_with_levels(
    directory: &std::path::Path,
    admit_community_profiles: bool,
    support_levels: &std::collections::BTreeMap<String, String>,
) -> Result<LoadedProfiles> {
    let entries = std::fs::read_dir(directory)
        .with_context(|| format!("reading the profiles directory {}", directory.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry =
            entry.with_context(|| format!("reading a profile entry in {}", directory.display()))?;
        let path = entry.path();
        if path.is_dir() && path.join("profil.yaml").is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    let mut registry = ProfileRegistry::new();
    let mut rejected = std::collections::BTreeMap::new();
    let mut invalid = std::collections::BTreeMap::new();
    let ned_id_default = DeviceProfile::from_yaml(
        "name: nos-ned-id-default\nbrand: generic\nmodel: NETCONF NED\nfamily: netconf\nsupport_level: communautaire\nrecognition: [\"nos:internal:ned-id-default\"]\nmodules: { source: get-schema, departure: [ietf-netconf] }\ntarget_datastore: candidate\nacquire_lock: true\nvalidate_before_commit: true\nread_filters: ['<config/>']\n",
    )
    .context("building the default profile for NETCONF NED identities")?;
    registry.add(ned_id_default)?;
    for path in paths {
        let folder_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned);
        let outcome = nos_connect::profile::DeviceProfile::do_load(&path).and_then(|profile| {
            if folder_name.as_deref() != Some(profile.name.as_str()) {
                return Err(nos_connect::errors::ConnectionError::InvalidProfile {
                    path_or_name: path.display().to_string(),
                    line: None,
                    field: Some("name".to_owned()),
                    reason: "the folder must carry the profile name".to_owned(),
                });
            }
            let name = profile.name.clone();
            let registry_level = support_levels.get(&name).map(String::as_str);
            let community = registry_level
                .map(|level| level == "communautaire" || level == "community")
                .unwrap_or(
                    profile.support_level
                        == nos_connect::profile::SupportLevel::Community,
                );
            let level = match registry_level {
                Some("certifie" | "certified") => "hardware-validated",
                Some("simulateur" | "simulator") => "tested on simulator",
                Some("communautaire" | "community") => "community, not verified",
                _ => profile.support_level.label(),
            };
            if !admit_community_profiles && community {
                tracing::warn!(profile = %name, support_level = level, "community profile ignored according to the configured policy");
                rejected.insert(
                    name,
                    "community profiles are disabled by configuration (admit_community_profiles: false)"
                        .to_owned(),
                );
                return Ok(());
            }
            registry.add(profile)?;
            tracing::info!(profile = %name, support_level = level, "device profile loaded");
            Ok(())
        });
        if let Err(error) = outcome {
            let reason = error.to_string();
            tracing::error!(path = %path.display(), error = %reason, "device profile ignored");
            if let Some(name) = folder_name {
                rejected.insert(name, reason.clone());
            }
            invalid.insert(path, reason);
        }
    }
    Ok(LoadedProfiles {
        registry,
        rejected,
        invalid,
    })
}

fn load_memory_store(store: &Store) -> Result<ServiceMemory> {
    let keys = store.annex_keys(MEMORY_ANNEX_PREFIX)?;
    let mut annexes = Vec::with_capacity(keys.len());
    for key in keys {
        let Some(text) = key.strip_prefix(MEMORY_ANNEX_PREFIX) else {
            continue;
        };
        let path = nos_data::path::DataPath::parse(text)
            .with_context(|| format!("invalid annex identifier {key}"))?;
        let id = IdInstance::from_path(&path);
        let bytes = read_mandatory_annex(store, &key)?;
        annexes.push((id, bytes));
    }
    ServiceMemory::since_annexes(&annexes).map_err(anyhow::Error::msg)
}

impl MemoryStorage for Server {
    async fn do_load(&self) -> Result<ServiceLoading, nos_services::errors::ServiceError> {
        let memory_keys = self
            .store
            .annex_keys(MEMORY_ANNEX_PREFIX)
            .map_err(|e| memory_storage_error(e.to_string()))?;
        let mut memories = Vec::with_capacity(memory_keys.len());
        let mut freshness = ServiceFreshness::default();
        for key in memory_keys {
            let suffix = key
                .strip_prefix(MEMORY_ANNEX_PREFIX)
                .ok_or_else(|| memory_storage_error(format!("prefix missing from {key}")))?;
            let path = nos_data::path::DataPath::parse(suffix)
                .map_err(|e| memory_storage_error(e.to_string()))?;
            let id = IdInstance::from_path(&path);
            let bytes = self
                .store
                .read_annex(&key)
                .map_err(|e| memory_storage_error(e.to_string()))?
                .ok_or_else(|| memory_storage_error(format!("annex missing : {key}")))?;
            let version = self
                .store
                .commit_number_annex(&key)
                .map_err(|e| memory_storage_error(e.to_string()))?;
            freshness.annexes.insert(key, version);
            memories.push((id, bytes));
        }
        let data_keys = self
            .store
            .annex_keys(DATA_ANNEX_PREFIX)
            .map_err(|e| memory_storage_error(e.to_string()))?;
        let mut data = BTreeMap::new();
        for key in data_keys {
            let suffix = key
                .strip_prefix(DATA_ANNEX_PREFIX)
                .ok_or_else(|| memory_storage_error(format!("prefix missing from {key}")))?;
            let path = nos_data::path::DataPath::parse(suffix)
                .map_err(|e| memory_storage_error(e.to_string()))?;
            let id = IdInstance::from_path(&path);
            let bytes = self
                .store
                .read_annex(&key)
                .map_err(|e| memory_storage_error(e.to_string()))?
                .ok_or_else(|| memory_storage_error(format!("annex missing : {key}")))?;
            let text = String::from_utf8(bytes).map_err(|e| memory_storage_error(e.to_string()))?;
            data.insert(id, text);
        }
        let memory = ServiceMemory::since_annexes(&memories)?;
        Ok(ServiceLoading {
            memory,
            data,
            freshness,
        })
    }

    async fn record(
        &self,
        plan: &nos_services::cycle::PlanService,
        _transaction: &nos_txn::tracked::IdTransaction,
    ) -> Result<AnnexesService, nos_services::errors::ServiceError> {
        nos_services::memory::plan_annexes(plan)
    }
}

fn memory_storage_error(reason: String) -> nos_services::errors::ServiceError {
    nos_services::errors::ServiceError::MemoryStorage { reason }
}

fn read_mandatory_annex(store: &Store, key: &str) -> Result<Vec<u8>> {
    store
        .read_annex(key)?
        .ok_or_else(|| anyhow::anyhow!("memory annex listed but missing : {key}"))
}

fn optional_master_key() -> Result<Option<MasterKey>, NorthError> {
    let configured = std::env::var_os(nos_devices::identifiers::MASTER_KEY_VARIABLE).is_some()
        || std::env::var_os(nos_devices::identifiers::MASTER_KEY_FILE_VARIABLE).is_some();
    if !configured {
        return Ok(None);
    }
    MasterKey::from_environment()
        .map(Some)
        .map_err(|error| NorthError::Usage {
            message: format!("invalid master key configuration : {error}"),
        })
}

impl TransactionExecutor for Server {
    type Guard = ServiceLockGuard;

    async fn lock_instances(
        &self,
        keys: &[String],
    ) -> Result<Self::Guard, nos_services::errors::ServiceError> {
        let wait_start = std::time::Instant::now();
        let mut identifiers = BTreeSet::new();
        for key in keys {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            key.hash(&mut hasher);
            let id = DeviceId::new(&format!("svc-{:016x}", hasher.finish()))
                .map_err(|e| memory_storage_error(e.to_string()))?;
            identifiers.insert(id);
        }
        let guard = self
            .locks
            .acquire(
                &identifiers,
                nos_txn::tracked::IdTransaction::new(),
                self.settings.lock_timeout,
            )
            .await
            .map_err(|e| nos_services::errors::ServiceError::Transaction(Box::new(e)))?;
        crate::observability::observe_lock_wait(wait_start.elapsed());
        Ok(ServiceLockGuard { _guard: guard })
    }

    fn schedule(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
    ) -> Result<nos_txn::transaction::PlanTransaction, nos_txn::errors::TxnError> {
        let connector = NetconfConnector::new();
        let clock = SystemClock;
        let context = TransactionContext::new(&self.store, &connector, &self.locks, self, &clock)
            .with_audit(&self.audit_log)
            .with_settings(self.settings.clone());
        transaction.schedule(&context, options).inspect(|plan| {
            tracing::Span::current().record("transaction_id", plan.id.to_string());
        })
    }

    async fn apply(
        &self,
        transaction: &Transaction,
        plan: &nos_txn::transaction::PlanTransaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> Result<nos_txn::transaction::TransactionReport, nos_services::errors::ServiceError> {
        for (name, expected) in &freshness.copies {
            let id = DeviceId::new(name).map_err(|e| memory_storage_error(e.to_string()))?;
            let record = Inventory::on(&self.store)
                .obtain(&id)
                .map_err(|e| memory_storage_error(e.to_string()))?
                .ok_or_else(|| memory_storage_error(format!("device missing : {name}")))?;
            let profile = self
                .profiles
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .obtain(&record.profile)
                .cloned()
                .ok_or_else(|| memory_storage_error(format!("profile missing for {name}")))?;
            let schema = self
                .obtain_or_rebuild_schema(&record, &profile)
                .map_err(|e| memory_storage_error(e.to_string()))?;
            let present = self
                .store
                .read_config(&id, &schema)
                .map_err(|e| memory_storage_error(e.to_string()))?
                .map(|config| config.version);
            if present != Some(*expected) {
                return Err(nos_services::errors::ServiceError::ServiceConflict {
                    element: format!("device {name}"),
                });
            }
        }
        for (key, expected) in &freshness.annexes {
            let present = self
                .store
                .commit_number_annex(key)
                .map_err(|e| memory_storage_error(e.to_string()))?;
            if present != *expected {
                return Err(nos_services::errors::ServiceError::ServiceConflict {
                    element: format!("annex {key}"),
                });
            }
        }
        let connector = self
            .fenced_connector(NetconfConnector::new())
            .map_err(|e| memory_storage_error(e.to_string()))?;
        let clock = SystemClock;
        let rules_actor = crate::operations_j7::actor_for_author(&options.author)
            .or_else(|| crate::operations_j7::actor_for_author("nos-server"));
        let mut context =
            TransactionContext::new(&self.store, &connector, &self.locks, self, &clock)
                .with_audit(&self.audit_log)
                .with_settings(self.settings.clone());
        if let Some(actor) = rules_actor.as_ref() {
            context = self.with_security_rules(context, actor, plan);
        }
        let key = self
            .effective_master_key()
            .map_err(|e| memory_storage_error(e.to_string()))?;
        if let Some(key) = key.as_deref() {
            context = context.with_master_key(key);
        }
        let ids: Vec<DeviceId> = plan
            .devices
            .iter()
            .map(|device| device.plan.device.clone())
            .collect();
        let participants = self
            .adapter_participants(&ids)
            .await
            .map_err(|e| memory_storage_error(e.to_string()))?;
        if let Some(participants) = participants {
            context = context.with_participants(participants);
        }
        let options = OptionsTransaction {
            persist: Some(plan.token.clone()),
            confirmed: plan.confirmed,
            ..options.clone()
        };
        let report = transaction
            .apply(&context, plan, &options)
            .await
            .map_err(|e| nos_services::errors::ServiceError::Transaction(Box::new(e)))?;
        if matches!(
            &report.outcome,
            nos_txn::transaction::TransactionResult::WasApplied { .. }
        ) {
            let changes = cdb_changes_from_plans(plan);
            if !changes.is_empty() {
                let bridge = self
                    .bridge_j6
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let Some(bridge) = bridge {
                    bridge.notify_cdb_changes(changes, false).await;
                }
            }
        }
        Ok(report)
    }

    async fn write_annex_only(
        &self,
        id: nos_txn::tracked::IdTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> Result<nos_txn::transaction::TransactionReport, nos_services::errors::ServiceError> {
        for (key, expected) in &freshness.annexes {
            let present = self
                .store
                .commit_number_annex(key)
                .map_err(|e| memory_storage_error(e.to_string()))?;
            if present != *expected {
                return Err(nos_services::errors::ServiceError::ServiceConflict {
                    element: format!("annex {key}"),
                });
            }
        }
        let mut transaction = Transaction::new_value();
        for annex in &annexes.writes {
            transaction.write_annex(&annex.key, annex.bytes.clone());
        }
        for key in &annexes.removals {
            transaction.remove_annex(key);
        }
        let _request_identifier = id;
        let plan = self
            .schedule(&transaction, options, annexes)
            .map_err(|e| nos_services::errors::ServiceError::Transaction(Box::new(e)))?;
        self.apply(&transaction, &plan, options, annexes, freshness)
            .await
    }
}

fn cdb_changes_from_plans(
    plan: &nos_txn::transaction::PlanTransaction,
) -> Vec<nos_compat::python_bridge::CdbChange> {
    plan.devices
        .iter()
        .flat_map(|device| {
            device
                .plan
                .difference
                .changes()
                .iter()
                .map(move |change| (device, change))
        })
        .map(|(device, change)| {
            cdb_change_from_data_change(
                change,
                format!(
                    "/ncs:devices/device{{{}}}/config{}",
                    device.plan.device, change.path
                ),
            )
        })
        .collect()
}

fn cdb_changes_from_operational_trees(
    before: &DataTree,
    after: &DataTree,
) -> Result<Vec<nos_compat::python_bridge::CdbChange>, nos_data::errors::DataError> {
    use nos_data::diff::ChangeKind;

    let difference = nos_data::diff::diff(before, after)?;
    let mut changes = Vec::new();
    for change in difference.changes() {
        match &change.kind {
            ChangeKind::Created { content, .. } => {
                changes.push(nos_compat::python_bridge::CdbChange {
                    keypath: change.path.to_string(),
                    operation: 1,
                    old_value: None,
                    new_value: None,
                });
                let mut subtree = DataTree::new(Arc::clone(before.schema()));
                subtree.graft(&content.path(), content.clone())?;
                changes.extend(subtree.browse().filter_map(|(path, node)| {
                    node.value().map(|_| nos_compat::python_bridge::CdbChange {
                        keypath: path.to_string(),
                        operation: 1,
                        old_value: None,
                        new_value: None,
                    })
                }));
            }
            ChangeKind::Deleted { old, .. } => {
                changes.push(nos_compat::python_bridge::CdbChange {
                    keypath: change.path.to_string(),
                    operation: 2,
                    old_value: None,
                    new_value: None,
                });
                let mut subtree = DataTree::new(Arc::clone(before.schema()));
                subtree.graft(&old.path(), old.clone())?;
                changes.extend(subtree.browse().filter_map(|(path, node)| {
                    node.value().map(|_| nos_compat::python_bridge::CdbChange {
                        keypath: path.to_string(),
                        operation: 2,
                        old_value: None,
                        new_value: None,
                    })
                }));
            }
            _ => changes.push(cdb_change_from_data_change(change, change.path.to_string())),
        }
    }
    Ok(changes)
}

fn operational_alarm_tree(
    schema: &Arc<YangContext>,
    alarms: &[nos_devices::alarms::Alarm],
) -> Result<DataTree, nos_data::errors::DataError> {
    use nos_data::path::{DataPath, Predicate, Step};

    let mut tree = DataTree::new(Arc::clone(schema));
    for alarm in alarms {
        let alarm_type = format!("nos-alarmes-compat:{}", alarm.key.alarm_type.identity());
        let base = DataPath::parse("/nos-alarmes-compat:alarms")?.join(Step::new_value(
            Some("nos-alarmes-compat"),
            "alarm-list",
            Predicate::Keys(vec![
                ("device".to_owned(), alarm.key.device.as_str().to_owned()),
                (
                    "managed-object".to_owned(),
                    alarm.key.managed_object.as_text().to_owned(),
                ),
                ("alarm-type".to_owned(), alarm_type),
                (
                    "specific-problem".to_owned(),
                    alarm.key.specific_problem.clone(),
                ),
            ]),
        ));
        for (leaf, value) in [
            ("is-cleared", alarm.is_erased.to_string()),
            (
                "last-perceived-severity",
                alarm.last_severity.name().to_owned(),
            ),
            ("last-status-change", alarm.last_change.nanos().to_string()),
            ("last-alarm-text", alarm.last_text.clone()),
        ] {
            tree.define_text(
                &base.join(Step::simple(Some("nos-alarmes-compat"), leaf)),
                &value,
            )?;
        }
        if let Some(processing) = &alarm.processing {
            for (leaf, value) in [
                ("operator-state", processing.state.name().to_owned()),
                ("operator", processing.actor.clone()),
                ("operator-note", processing.note.clone()),
            ] {
                tree.define_text(
                    &base.join(Step::simple(Some("nos-alarmes-compat"), leaf)),
                    &value,
                )?;
            }
        }
        for change in &alarm.history_log {
            let history = base.join(Step::new_value(
                Some("nos-alarmes-compat"),
                "severity-history",
                Predicate::Keys(vec![(
                    "received-time".to_owned(),
                    change.receive_time.nanos().to_string(),
                )]),
            ));
            for (leaf, value) in [
                ("event-time", change.event_time.nanos().to_string()),
                ("severity", change.severity.name().to_owned()),
                ("alarm-text", change.text.clone()),
            ] {
                tree.define_text(
                    &history.join(Step::simple(Some("nos-alarmes-compat"), leaf)),
                    &value,
                )?;
            }
        }
    }
    Ok(tree)
}

fn operational_device_state_tree(
    schema: &Arc<YangContext>,
    devices: &[(DeviceId, String)],
) -> Result<DataTree, NorthError> {
    use nos_data::path::{DataPath, Predicate, Step};

    let mut tree = DataTree::new(Arc::clone(schema));
    if schema
        .node("/tailf-ncs:devices/device/state/ned-warning")
        .is_err()
    {
        return Ok(tree);
    }
    for (device, warning) in devices {
        let path = DataPath::parse("/tailf-ncs:devices")
            .map_err(|error| NorthError::Data(Box::new(error)))?
            .join(Step::new_value(
                Some("tailf-ncs"),
                "device",
                Predicate::Keys(vec![("name".to_owned(), device.as_str().to_owned())]),
            ))
            .join(Step::simple(Some("tailf-ncs"), "state"))
            .join(Step::simple(Some("tailf-ncs"), "ned-warning"));
        tree.define_text(&path, warning)
            .map_err(|error| NorthError::Data(Box::new(error)))?;
    }
    Ok(tree)
}

fn operational_commit_queue_item_tree(
    schema: &Arc<YangContext>,
    id: u64,
    status: &str,
) -> Result<DataTree, nos_data::errors::DataError> {
    use nos_data::path::{DataPath, Predicate, Step};

    let mut tree = DataTree::new(Arc::clone(schema));
    let path = DataPath::parse("/tailf-ncs:devices/tailf-ncs:commit-queue")?.join(Step::new_value(
        Some("tailf-ncs"),
        "queue-item",
        Predicate::Keys(vec![("id".to_owned(), id.to_string())]),
    ));
    tree.define_text(
        &path.join(Step::simple(Some("tailf-ncs"), "status")),
        status,
    )?;
    Ok(tree)
}

fn cdb_change_from_data_change(
    change: &nos_data::diff::Change,
    keypath: String,
) -> nos_compat::python_bridge::CdbChange {
    let (operation, old_value, new_value) = match &change.kind {
        nos_data::diff::ChangeKind::Created { .. } => (1, None, None),
        nos_data::diff::ChangeKind::Deleted { .. } => (2, None, None),
        nos_data::diff::ChangeKind::ModifiedValue { prior, after } => (
            4,
            Some(prior.canonical_form()),
            Some(after.canonical_form()),
        ),
        nos_data::diff::ChangeKind::Moved { .. } => (5, None, None),
    };
    nos_compat::python_bridge::CdbChange {
        keypath,
        operation,
        old_value,
        new_value,
    }
}

fn data_kicker_invocations(
    kicker_config: &DataTree,
    before: &DataTree,
    after: &DataTree,
    tid: String,
) -> Vec<(i32, crate::kickers::KickerInvocation)> {
    let configured = match crate::kickers::configured_data_kickers(kicker_config) {
        Ok(configured) => configured,
        Err(error) => {
            tracing::warn!(error = %error, "cannot read configured data kickers");
            return Vec::new();
        }
    };
    let difference = match nos_data::diff::diff(before, after) {
        Ok(difference) => difference,
        Err(error) => {
            tracing::warn!(error = %error, "cannot compare server configuration for kickers");
            return Vec::new();
        }
    };
    configured
        .into_iter()
        .filter_map(|kicker| {
            match crate::kickers::data_kicker_transition(
                &kicker,
                before,
                after,
                difference.changes(),
            ) {
                Ok(Some(path)) => Some((
                    kicker.priority,
                    crate::kickers::data_invocation(&kicker, path, tid.clone()),
                )),
                Ok(None) => None,
                Err(_) => {
                    tracing::warn!(kicker_id = %kicker.id, "cannot evaluate data kicker");
                    None
                }
            }
        })
        .collect()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Substitute {
    version: u32,
    service_point: String,
    rules: Vec<SubstituteRule>,
}

const SERVICE_FILE_LIMIT: u64 = 4 * 1024 * 1024;
const YANG_FILE_LIMIT_DEFAULT: u64 = 256 * 1024 * 1024;

fn read_service_file(file: &Path, refuse_link: bool) -> Result<String, String> {
    read_limited_file(file, refuse_link, SERVICE_FILE_LIMIT)
}

fn read_limited_file(file: &Path, refuse_link: bool, limit: u64) -> Result<String, String> {
    let metadata = if refuse_link {
        std::fs::symlink_metadata(file)
    } else {
        std::fs::metadata(file)
    }
    .map_err(|error| format!("{} : cannot read : {error}", file.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!("{} : a regular file is expected", file.display()));
    }
    if refuse_link && metadata.file_type().is_symlink() {
        return Err(format!("{} : symbolic links are refused", file.display()));
    }
    let mut open_file = std::fs::File::open(file)
        .map_err(|error| format!("{} : cannot open : {error}", file.display()))?;
    let mut bytes = Vec::new();
    open_file
        .by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{} : cannot read : {error}", file.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{} : exceeds the read limit", file.display()));
    }
    String::from_utf8(bytes)
        .map_err(|error| format!("{} : invalid UTF-8 : {error}", file.display()))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubstituteRule {
    profile: String,
    template: String,
    devices: String,
    #[serde(default)]
    variables: HashMap<String, String>,
}

fn build_nano_engine(
    schemas: &Arc<SchemaServices>,
    nano_callbacks: &Arc<nos_services::nano::NanoCallbackRegistry>,
) -> Option<nos_services::nano::NanoEngine> {
    let mut merged = nos_services::nano::NanoModelRegistry::default();
    let by_pkg = schemas
        .by_package
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    for schema in by_pkg.values() {
        if let Ok(extracted) = nos_services::nano::extract_nano_models(schema) {
            merged.outlines.extend(extracted.outlines);
            merged.behavior_trees.extend(extracted.behavior_trees);
            merged.module_prefixes.extend(extracted.module_prefixes);
        }
    }
    drop(by_pkg);
    if merged.behavior_trees.is_empty() {
        return None;
    }
    let provider: Arc<dyn FournisseurSchemasService> =
        Arc::clone(schemas) as Arc<dyn FournisseurSchemasService>;
    Some(nos_services::nano::NanoEngine::new(
        merged,
        Arc::clone(nano_callbacks),
        provider,
    ))
}

#[cfg(test)]
fn load_services(
    configuration: &Configuration,
    registry: &Arc<ServicePointRegistry>,
    schemas: &Arc<SchemaServices>,
) -> Result<Vec<PackageState>> {
    let nano_callbacks = Arc::new(nos_services::nano::NanoCallbackRegistry::new());
    load_services_with_nano(configuration, registry, &nano_callbacks, schemas)
}

fn compile_package_schema_with_neds(
    source_ncs: Option<&NcsModelSource>,
    yang_files: &[PathBuf],
    ned_identities: &[nos_compat::meta_package::NedIdentity],
) -> Result<Arc<YangContext>, String> {
    let build_base = |extra: &[String]| -> Result<YangContext, String> {
        let mut builder = ContextBuilder::new();
        if let Some(source) = source_ncs {
            builder = source
                .clone()
                .add_to_builder(builder)
                .map_err(|e| e.to_string())?;
        }
        let mut search_dirs: Vec<PathBuf> = Vec::new();
        for file in yang_files {
            if let Some(parent) = file.parent()
                && !search_dirs.iter().any(|dir| dir == parent)
            {
                search_dirs.push(parent.to_path_buf());
                builder = builder.search_path(parent);
            }
            let content = read_service_file(file, true)?;
            let format = match file
                .extension()
                .and_then(|extension| extension.to_str())
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("yang") => nos_yang::context::FormatSource::Yang,
                Some("yin") => nos_yang::context::FormatSource::Yin,
                _ => return Err(format!("invalid YANG extension : {}", file.display())),
            };
            let current = std::mem::replace(&mut builder, ContextBuilder::new());
            builder = current
                .add_module_text(&content, format)
                .map_err(|e| e.to_string())?;
        }
        for module in extra {
            let current = std::mem::replace(&mut builder, ContextBuilder::new());
            builder = current
                .add_module_text(module, nos_yang::context::FormatSource::Yang)
                .map_err(|e| e.to_string())?;
        }
        builder.compile().map_err(|e| e.to_string())
    };
    let mut compiled = build_base(&[])?;
    if !ned_identities.is_empty() {
        let synthesized =
            crate::server_schema::synthesize_ned_identity_modules(&compiled, ned_identities);
        if !synthesized.is_empty() {
            let texts: Vec<String> = synthesized.into_iter().map(|(_, text)| text).collect();
            if let Ok(with_neds) = build_base(&texts) {
                compiled = with_neds;
            }
        }
    }
    Ok(Arc::new(compiled))
}

fn load_services_with_nano(
    configuration: &Configuration,
    registry: &Arc<ServicePointRegistry>,
    nano_callbacks: &Arc<nos_services::nano::NanoCallbackRegistry>,
    schemas: &Arc<SchemaServices>,
) -> Result<Vec<PackageState>> {
    load_services_with_nano_and_neds(configuration, registry, nano_callbacks, schemas, &[])
}

fn load_services_with_nano_and_neds(
    configuration: &Configuration,
    registry: &Arc<ServicePointRegistry>,
    nano_callbacks: &Arc<nos_services::nano::NanoCallbackRegistry>,
    schemas: &Arc<SchemaServices>,
    ned_identities: &[nos_compat::meta_package::NedIdentity],
) -> Result<Vec<PackageState>> {
    let mut states = Vec::new();
    let mut processed_substitute = false;
    if let Some(folder) = configuration.packages.as_deref() {
        let metadata = std::fs::metadata(folder)
            .with_context(|| format!("reading package folder {}", folder.display()))?;
        if !metadata.is_dir() {
            anyhow::bail!("--packages must designate a folder : {}", folder.display());
        }
        std::fs::read_dir(folder)
            .with_context(|| format!("package folder unreadable : {}", folder.display()))?;
        match load_folder_tolerant(folder) {
            Ok(outcome) => {
                let source_ncs = NcsModelSource::from_environment();
                let mut valid_templates = HashMap::<(String, String), Arc<Template>>::new();
                for package in outcome.packages {
                    let name = package.name().to_owned();
                    let mut builder = ContextBuilder::new();
                    if let Ok(Some(source)) = &source_ncs {
                        match source.clone().add_to_builder(builder) {
                            Ok(avec_ncs) => builder = avec_ncs,
                            Err(error) => {
                                signal_package(&name, &error.to_string());
                                states.push(PackageState {
                                    name,
                                    error: Some(error.to_string()),
                                });
                                continue;
                            }
                        }
                    }
                    if let Err(error) = &source_ncs {
                        signal_package(&name, &error.to_string());
                        states.push(PackageState {
                            name,
                            error: Some(error.to_string()),
                        });
                        continue;
                    }
                    let mut failure = None;
                    let package_meta = if package.folder().join("package-meta-data.xml").is_file() {
                        match nos_compat::meta_package::read_package_directory(package.folder()) {
                            Ok(meta) => {
                                if meta.name != name {
                                    tracing::warn!(folder = %package.folder().display(), package = %meta.name, "package folder name differs from metadata name");
                                }
                                Some(meta)
                            }
                            Err(error) => {
                                tracing::warn!(package = %name, error = %error, "invalid package metadata; using strict template loading mode");
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let template_loading_mode = match package_meta
                        .as_ref()
                        .map(|meta| meta.mode_templates)
                        .unwrap_or(nos_compat::meta_package::TemplateLoadingMode::Strict)
                    {
                        nos_compat::meta_package::TemplateLoadingMode::Strict => {
                            nos_services::template::TemplateLoadingMode::Strict
                        }
                        nos_compat::meta_package::TemplateLoadingMode::Releases => {
                            nos_services::template::TemplateLoadingMode::Relaxed
                        }
                    };
                    // One search directory per distinct folder: libyang refuses a directory added twice.
                    let mut search_dirs: Vec<PathBuf> = Vec::new();
                    for file in package.yang_models() {
                        if let Some(parent) = file.parent()
                            && !search_dirs.iter().any(|dir| dir == parent)
                        {
                            search_dirs.push(parent.to_path_buf());
                            builder = builder.search_path(parent);
                        }
                        let yang_limit = configuration
                            .yang_file_max_mib
                            .min(YANG_FILE_LIMIT_DEFAULT / (1024 * 1024))
                            .saturating_mul(1024 * 1024);
                        let content = match read_limited_file(file, true, yang_limit) {
                            Ok(content) => content,
                            Err(error) => {
                                failure = Some(error);
                                break;
                            }
                        };
                        let format = match file
                            .extension()
                            .and_then(|extension| extension.to_str())
                            .map(str::to_ascii_lowercase)
                            .as_deref()
                        {
                            Some("yang") => nos_yang::context::FormatSource::Yang,
                            Some("yin") => nos_yang::context::FormatSource::Yin,
                            _ => {
                                failure =
                                    Some(format!("invalid YANG extension : {}", file.display()));
                                break;
                            }
                        };
                        let current = std::mem::replace(&mut builder, ContextBuilder::new());
                        match current.add_module_text(&content, format) {
                            Ok(next) => builder = next,
                            Err(error) => {
                                failure = Some(error.to_string());
                                break;
                            }
                        }
                    }
                    let mut schema_package = None;
                    if failure.is_none() && !package.yang_models().is_empty() {
                        match builder.compile() {
                            Ok(schema) => {
                                if !ned_identities.is_empty() {
                                    let synthesized =
                                        crate::server_schema::synthesize_ned_identity_modules(
                                            &schema,
                                            ned_identities,
                                        );
                                    if !synthesized.is_empty()
                                        && let Ok(rebuilt) = compile_package_schema_with_neds(
                                            source_ncs.as_ref().ok().and_then(|o| o.as_ref()),
                                            package.yang_models(),
                                            ned_identities,
                                        )
                                    {
                                        schema_package = Some(rebuilt);
                                    } else {
                                        schema_package = Some(Arc::new(schema));
                                    }
                                } else {
                                    schema_package = Some(Arc::new(schema));
                                }
                            }
                            Err(error) => failure = Some(error.to_string()),
                        }
                    }
                    let mut templates = Vec::new();
                    if failure.is_none() {
                        let mut raw_templates: Vec<(String, String)> = Vec::new();
                        for entry in package.templates() {
                            let content = match read_service_file(entry.file(), true) {
                                Ok(content) => content,
                                Err(error) => {
                                    failure = Some(format!(
                                        "cannot read {} : {error}",
                                        entry.file().display()
                                    ));
                                    break;
                                }
                            };
                            raw_templates.push((entry.name().to_owned(), content));
                        }
                        if failure.is_none() {
                            let refs: Vec<(&str, &str)> = raw_templates
                                .iter()
                                .map(|(n, s)| (n.as_str(), s.as_str()))
                                .collect();
                            match Template::parse_package_with_loading_mode(
                                &refs,
                                template_loading_mode,
                            ) {
                                Ok(parsed) => {
                                    if template_loading_mode
                                        == nos_services::template::TemplateLoadingMode::Strict
                                        && let Err(error) = validate_template_ned_ids(
                                            &parsed,
                                            package_meta.as_ref(),
                                        )
                                    {
                                        failure = Some(error);
                                    } else {
                                        templates = parsed;
                                    }
                                }
                                Err(error) => failure = Some(error.to_string()),
                            }
                        }
                    }
                    if let Some(reason) = failure {
                        signal_package(&name, &reason);
                        states.push(PackageState {
                            name,
                            error: Some(reason),
                        });
                        continue;
                    }
                    let temporary = ServicePointRegistry::new();
                    for template in &templates {
                        if template.componenttype().is_some() {
                            continue;
                        }
                        if template.servicepoint().is_some()
                            && let Err(error) = temporary.record_template(template.clone())
                        {
                            failure = Some(error.to_string());
                            break;
                        }
                        if let Some(point) = template.servicepoint()
                            && registry.obtain(point).is_ok()
                        {
                            failure = Some(format!("service point already registered : {point}"));
                            break;
                        }
                    }
                    if let Some(reason) = failure {
                        signal_package(&name, &reason);
                        states.push(PackageState {
                            name,
                            error: Some(reason),
                        });
                        continue;
                    }
                    for template in templates {
                        let template = Arc::new(template);
                        let template_name = template.name().to_owned();
                        valid_templates
                            .insert((name.clone(), template_name), Arc::clone(&template));
                        if template.componenttype().is_some() {
                            if let Err(error) =
                                nano_callbacks.register_template(Arc::clone(&template))
                            {
                                failure = Some(error.to_string());
                                break;
                            }
                            nano_callbacks.register_package_template(&name, Arc::clone(&template));
                            registry.record_package_template(&name, Arc::clone(&template));
                            continue;
                        }
                        if template.servicepoint().is_none() {
                            nano_callbacks.register_package_template(&name, Arc::clone(&template));
                            registry.record_package_template(&name, Arc::clone(&template));
                            continue;
                        }
                        if let Err(error) =
                            registry.record_template_for_package(&name, (*template).clone())
                        {
                            let reason = error.to_string();
                            failure = Some(reason);
                            break;
                        }
                        nano_callbacks.register_package_template(&name, Arc::clone(&template));
                    }
                    if let Some(reason) = failure {
                        registry.remove_package_templates(&name);
                        nano_callbacks.remove_package_templates(&name);
                        signal_package(&name, &reason);
                        states.push(PackageState {
                            name,
                            error: Some(reason),
                        });
                        continue;
                    }
                    if let Some(schema) = schema_package {
                        schemas
                            .by_package
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(name.clone(), schema);
                        schemas
                            .package_yang_paths
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(name.clone(), package.yang_models().to_vec());
                    }
                    states.push(PackageState { name, error: None });
                }
                for (name, error) in outcome.discarded {
                    let reason = error.to_string();
                    signal_package(&name, &reason);
                    states.push(PackageState {
                        name,
                        error: Some(reason),
                    });
                }
                if let Some(file) = configuration.substitute.as_deref() {
                    processed_substitute = true;
                    match validate_substitute(file) {
                        Ok(substitute) => {
                            let references = substitute
                                .rules
                                .iter()
                                .map(|r| {
                                    let matches = valid_templates
                                        .iter()
                                        .filter(|((_, name), _)| name == &r.template)
                                        .map(|((package, name), template)| {
                                            ((package.clone(), name.clone()), Arc::clone(template))
                                        })
                                        .collect::<Vec<_>>();
                                    (r.template.clone(), matches)
                                })
                                .collect::<Vec<_>>();
                            if let Some((name, _)) = references
                                .iter()
                                .find(|(_, templates)| templates.len() != 1)
                            {
                                let reason = format!("template {name} missing or ambiguous");
                                eprintln!("warning : substitute {} : {reason}", file.display());
                                tracing::warn!(error = %reason, "substitute callback not registered");
                            } else {
                                let templates =
                                    references.into_iter().flat_map(|(_, refs)| refs).collect();
                                let callback = Arc::new(CallbackFromSubstitute {
                                    substitute: substitute.clone(),
                                    templates,
                                    schemas: Arc::clone(schemas),
                                });
                                if let Err(error) = registry.record(
                                    &substitute.service_point,
                                    Implementation::Callback(callback),
                                ) {
                                    let reason = error.to_string();
                                    eprintln!("warning : substitute {} : {reason}", file.display());
                                    tracing::warn!(error = %reason, "substitute callback not registered");
                                }
                            }
                        }
                        Err(reason) => {
                            eprintln!("warning : substitute {reason}");
                            tracing::warn!(error = %reason, "service substitute ignored");
                        }
                    }
                }
            }
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "invalid package folder {} : {error}",
                    folder.display()
                ));
            }
        }
    }
    if !processed_substitute && let Some(file) = configuration.substitute.as_deref() {
        match validate_substitute(file) {
            Err(reason) => {
                eprintln!("warning : substitute {reason}");
                tracing::warn!(error = %reason, "service substitute ignored");
            }
            Ok(substitute) => {
                let reason = format!(
                    "template {} not found because no package was loaded",
                    substitute.rules[0].template
                );
                eprintln!("warning : substitute {} : {reason}", file.display());
                tracing::warn!(error = %reason, "substitute callback not registered");
            }
        }
    }
    Ok(states)
}

/// A strict service package must declare every NED identity condition that its templates use.
/// Relaxed packages keep the template branches and let them select at evaluation time.
fn validate_template_ned_ids(
    templates: &[Template],
    meta: Option<&nos_compat::meta_package::MetaPackage>,
) -> Result<(), String> {
    use nos_services::template::{InstructionTemplate, NedIdKind, NodeTemplate};

    fn walk(
        nodes: &[NodeTemplate],
        meta: Option<&nos_compat::meta_package::MetaPackage>,
    ) -> Result<(), String> {
        for node in nodes {
            match node {
                NodeTemplate::Element { children, .. } => walk(children, meta)?,
                NodeTemplate::Instruction(InstructionTemplate::IfNedId {
                    branches,
                    otherwise,
                    ..
                }) => {
                    for (kind, condition, body) in branches {
                        let supported = match kind {
                            NedIdKind::Credentials => condition.split_whitespace().all(|value| {
                                let Some((namespace, name)) = value.rsplit_once(':') else {
                                    return false;
                                };
                                let identity =
                                    nos_compat::meta_package::NedIdentity::new(namespace, name);
                                meta.is_some_and(|package| package.supported_ned_id(&identity))
                            }),
                            NedIdKind::Pattern => meta.is_some_and(|package| {
                                package
                                    .ned_id_expressions
                                    .iter()
                                    .any(|value| value == condition)
                            }),
                        };
                        if !supported {
                            return Err(format!(
                                "template uses undeclared NED condition '{condition}'; declare it with supported-ned-id or supported-ned-id-match"
                            ));
                        }
                        walk(body, meta)?;
                    }
                    if let Some(body) = otherwise {
                        walk(body, meta)?;
                    }
                }
                NodeTemplate::Instruction(InstructionTemplate::If {
                    branches,
                    otherwise,
                    ..
                }) => {
                    for (_, body) in branches {
                        walk(body, meta)?;
                    }
                    if let Some(body) = otherwise {
                        walk(body, meta)?;
                    }
                }
                NodeTemplate::Instruction(InstructionTemplate::ForEach { body, .. })
                | NodeTemplate::Instruction(InstructionTemplate::For { body, .. }) => {
                    walk(body, meta)?;
                }
                NodeTemplate::Text { .. }
                | NodeTemplate::Instruction(InstructionTemplate::Set { .. })
                | NodeTemplate::Instruction(InstructionTemplate::TreeCopy { .. })
                | NodeTemplate::Instruction(InstructionTemplate::ChangeRoot { .. })
                | NodeTemplate::Instruction(InstructionTemplate::ChangeContext { .. })
                | NodeTemplate::Instruction(InstructionTemplate::SaveContext { .. })
                | NodeTemplate::Instruction(InstructionTemplate::SwitchContext { .. }) => {}
            }
        }
        Ok(())
    }

    for template in templates {
        walk(std::slice::from_ref(template.root()), meta)?;
    }
    Ok(())
}

struct CallbackFromSubstitute {
    substitute: Substitute,
    templates: HashMap<(String, String), Arc<Template>>,
    schemas: Arc<SchemaServices>,
}

impl ServiceCallback for CallbackFromSubstitute {
    fn create(
        &self,
        context: &TemplateContext<'_>,
    ) -> Result<Effects, nos_services::errors::ServiceError> {
        let prefixes = Prefixes::new();
        let path = context.instance().clone();
        let tree = context.data();
        let xpath = XPathContext::new(tree, &path);
        let mut effects = Vec::new();
        let provider: Arc<dyn FournisseurSchemasService> = self.schemas.clone();
        let mut seen_devices = std::collections::BTreeSet::new();
        let mut matching_devices = std::collections::BTreeSet::new();
        for rule in &self.substitute.rules {
            let expression = Expression::parse(&rule.devices, &prefixes).map_err(|e| {
                nos_services::errors::ServiceError::CallbackFailed {
                    point: self.substitute.service_point.clone(),
                    reason: e.to_string(),
                }
            })?;
            let candidates = expression.evaluate_nodes(&xpath).map_err(|e| {
                nos_services::errors::ServiceError::CallbackFailed {
                    point: self.substitute.service_point.clone(),
                    reason: e.to_string(),
                }
            })?;
            for candidate in candidates {
                let view = tree.obtain(&candidate);
                let device = view
                    .and_then(|v| v.value())
                    .map(|v| v.canonical_form())
                    .unwrap_or_else(|| {
                        candidate
                            .last_step()
                            .map(|e| e.name.clone())
                            .unwrap_or_default()
                    });
                seen_devices.insert(device.clone());
                if self.schemas.profile(&device).as_deref() == Some(rule.profile.as_str()) {
                    matching_devices.insert(device.clone());
                } else {
                    continue;
                }
                let mut template_context =
                    TemplateContext::new(tree, path.clone(), Arc::clone(&provider))
                        .with_variable("DEVICE", &device);
                for (name, value) in &rule.variables {
                    let expr = Expression::parse(value, &prefixes).map_err(|e| {
                        nos_services::errors::ServiceError::CallbackFailed {
                            point: self.substitute.service_point.clone(),
                            reason: e.to_string(),
                        }
                    })?;
                    let value = expr
                        .evaluate(&xpath)
                        .and_then(|v| v.as_chain(&xpath))
                        .map_err(|e| nos_services::errors::ServiceError::CallbackFailed {
                            point: self.substitute.service_point.clone(),
                            reason: e.to_string(),
                        })?;
                    template_context = template_context.with_variable(name, &value);
                }
                let template = self
                    .templates
                    .iter()
                    .find(|((_, name), _)| name == &rule.template)
                    .map(|(_, template)| template)
                    .ok_or_else(|| nos_services::errors::ServiceError::CallbackFailed {
                        point: self.substitute.service_point.clone(),
                        reason: format!("template {} not found", rule.template),
                    })?;
                let output = template.apply(&template_context).map_err(|e| {
                    nos_services::errors::ServiceError::CallbackFailed {
                        point: self.substitute.service_point.clone(),
                        reason: e.to_string(),
                    }
                })?;
                effects.extend_from_slice(output.effects());
            }
        }
        if let Some(device) = seen_devices.difference(&matching_devices).next() {
            return Err(nos_services::errors::ServiceError::CallbackFailed {
                point: self.substitute.service_point.clone(),
                reason: format!("device {device} matches no rule profile"),
            });
        }
        if effects.is_empty() {
            return Err(nos_services::errors::ServiceError::CallbackFailed {
                point: self.substitute.service_point.clone(),
                reason: format!(
                    "no matching profile device ({})",
                    self.substitute
                        .rules
                        .iter()
                        .map(|r| r.profile.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }
        Ok(Effects::new(effects))
    }
    fn dependencies(&self) -> Vec<String> {
        self.substitute
            .rules
            .iter()
            .flat_map(|r| {
                let mut dependencies = vec![r.devices.clone()];
                dependencies.extend(r.variables.values().cloned());
                if let Some((_, template)) = self
                    .templates
                    .iter()
                    .find(|((_, name), _)| name == &r.template)
                {
                    dependencies.extend(template.dependencies());
                }
                dependencies.into_iter()
            })
            .collect()
    }
}

fn signal_package(name: &str, reason: &str) {
    let on_name = name
        .chars()
        .flat_map(char::escape_default)
        .collect::<String>();
    eprintln!("warning : package {on_name} : {reason}");
    tracing::warn!(package = %on_name, error = %reason, "package discarded at startup");
}

fn validate_substitute(file: &Path) -> Result<Substitute, String> {
    let content = read_service_file(file, true)?;
    let substitute: Substitute = yaml_serde::from_str(&content)
        .map_err(|error| format!("{} : invalid YAML : {error}", file.display()))?;
    if substitute.version != 1 {
        return Err(format!(
            "{} : version {} refused (1 expected)",
            file.display(),
            substitute.version
        ));
    }
    if substitute.rules.is_empty() {
        return Err(format!("{} : the rules list is empty", file.display()));
    }
    let prefixes = Prefixes::new();
    for rule in &substitute.rules {
        Expression::parse(&rule.devices, &prefixes)
            .map_err(|e| format!("{} : invalid XPath equipements : {e}", file.display()))?;
        for expression in rule.variables.values() {
            Expression::parse(expression, &prefixes)
                .map_err(|e| format!("{} : invalid variable XPath : {e}", file.display()))?;
        }
    }
    let _references = (
        &substitute.service_point,
        substitute
            .rules
            .iter()
            .map(|rule| {
                (
                    &rule.profile,
                    &rule.template,
                    &rule.devices,
                    &rule.variables,
                )
            })
            .collect::<Vec<_>>(),
    );
    Ok(substitute)
}

impl Server {
    /// Preview of several service requests of the same schema planned as one cycle.
    async fn compute_service_batch(
        &self,
        requests: &[nos_north::commands::ServiceRequest],
        format: nos_services::preview::PreviewFormat,
        meta_data: bool,
    ) -> Result<nos_north::commands::ServiceProject, NorthError> {
        if !requests.is_empty()
            && requests
                .iter()
                .all(|req| self.is_nano_servicepoint(service_request_point(req)))
        {
            return self.compute_nano_service_batch(requests, None, None).await;
        }
        let (plan, transaction, _schema, _fraicheur, _guard) =
            self.compute_service_batch_plan(requests).await?;
        let text = make_preview(
            &plan,
            transaction.as_ref(),
            format,
            &PreviewOptions {
                with_meta_data: meta_data,
            },
        )
        .map_err(|e| NorthError::Service(Box::new(e)))?;
        let text = preview_mask::mask_service_text(
            text,
            &plan,
            transaction.as_ref(),
            &SchemasFromServer { server: self },
        );
        Ok(nos_north::commands::ServiceProject {
            text,
            fingerprint: transaction.map(|t| t.fingerprint),
            empty: plan.is_empty(),
            memory_modified: plan.memory_modified(),
        })
    }
}

impl ServicesEngine for Server {
    fn list_services(
        &self,
    ) -> impl std::future::Future<Output = Result<ServiceList, NorthError>> + Send {
        let outcome = (|| {
            let mut points: Vec<_> = self
                .services_registry
                .points()
                .into_iter()
                .map(|point| nos_north::commands::ServicePointList {
                    point,
                    instances: Vec::new(),
                })
                .collect();
            let keys = self
                .store
                .annex_keys("service_donnees/")
                .map_err(|e| NorthError::Storage(Box::new(e)))?;
            for key in keys {
                if let Some(instance) = key.strip_prefix("service_donnees/") {
                    let path = nos_data::path::DataPath::parse(instance).map_err(|e| {
                        NorthError::Usage {
                            message: e.to_string(),
                        }
                    })?;
                    let value_key = instance_key(&path).unwrap_or_else(|| instance.to_owned());
                    let instance_id = IdInstance::from_path(&path);
                    let servicepoint = self.point_instance(&instance_id);
                    if let Some(point) = servicepoint {
                        if let Some(entry) = points.iter_mut().find(|p| p.point == point) {
                            entry.instances.push(value_key.clone());
                        }
                    } else {
                        tracing::warn!(instance = %instance, "service point not resolved for a persisted instance");
                    }
                }
            }
            for point in &mut points {
                point.instances.sort();
                point.instances.dedup();
            }
            Ok(ServiceList {
                points,
                packages: self.packages.clone(),
            })
        })();
        std::future::ready(outcome)
    }

    async fn compute_service(
        &self,
        request: &nos_north::commands::ServiceRequest,
        format: nos_services::preview::PreviewFormat,
        meta_data: bool,
    ) -> Result<nos_north::commands::ServiceProject, NorthError> {
        self.compute_service_batch(std::slice::from_ref(request), format, meta_data)
            .await
    }

    fn apply_service(
        &self,
        request: &nos_north::commands::ServiceRequest,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl std::future::Future<Output = Result<nos_north::commands::ServiceReport, NorthError>> + Send
    {
        self.apply_plan_service(request, fingerprint, message, author)
    }

    fn verify_service_sync(
        &self,
        point: &str,
        key: &str,
    ) -> impl std::future::Future<
        Output = Result<nos_services::redeployment::ServiceSyncState, NorthError>,
    > + Send {
        self.verify_internal_service_sync(point, key)
    }

    fn modifications_service(
        &self,
        point: &str,
        key: &str,
        inverse: bool,
        format: nos_services::preview::FormatModifications,
    ) -> impl std::future::Future<Output = Result<String, NorthError>> + Send {
        let outcome = (|| {
            let implementation = self
                .services_registry
                .obtain(point)
                .map_err(|e| NorthError::Service(Box::new(e)))?;
            let _ = implementation;
            let memory = self
                .memory_service()
                .map_err(|e| NorthError::Service(Box::new(e)))?;
            let instance = memory
                .instances()
                .into_iter()
                .find(|candidate| {
                    self.point_instance(candidate).as_deref() == Some(point)
                        && candidate
                            .path()
                            .ok()
                            .is_some_and(|p| instance_key_matches(&p, key))
                })
                .or_else(|| find_instance_by_key(&memory, point, key, &self.schemas_services))
                .ok_or_else(|| NorthError::Usage {
                    message: "unknown service instance".to_owned(),
                })?;
            let modifications = if inverse {
                memory.inverse_modifications(&instance)
            } else {
                memory.modifications(&instance)
            }
            .map_err(|e| NorthError::Service(Box::new(e)))?;
            let schemas = SchemasFromServer { server: self };
            render_changes(&modifications, format, &schemas)
                .map(|text| preview_mask::mask_modifications_text(text, &modifications, &schemas))
                .map_err(|e| NorthError::Service(Box::new(e)))
        })();
        std::future::ready(outcome)
    }
}

struct SchemasFromServer<'a> {
    server: &'a Server,
}

fn service_request_point(request: &nos_north::commands::ServiceRequest) -> &str {
    match request {
        nos_north::commands::ServiceRequest::Create { point, .. }
        | nos_north::commands::ServiceRequest::Modify { point, .. }
        | nos_north::commands::ServiceRequest::Delete { point, .. }
        | nos_north::commands::ServiceRequest::Redeploy { point, .. } => point.as_str(),
    }
}

const VALIDATION_DISPLAY_LIMIT: usize = 20;

fn validation_show_path(
    path: &nos_data::path::DataPath,
    module_prefixes: &BTreeMap<String, String>,
) -> String {
    let mut rendered = String::new();
    let mut path_text = path.to_string();
    for (module, prefix) in module_prefixes {
        path_text = path_text.replace(&format!("/{module}:"), &format!("/{prefix}:"));
    }
    for segment in path_text.trim_start_matches('/').split('/') {
        let (node, predicate) = segment
            .split_once('[')
            .map_or((segment, None), |(node, predicate)| (node, Some(predicate)));
        if !rendered.is_empty() {
            rendered.push(' ');
        }
        rendered.push_str(node);
        if let Some(predicate) = predicate.and_then(|v| v.strip_suffix(']'))
            && let Some((_, value)) = predicate.split_once('=')
        {
            rendered.push(' ');
            rendered.push_str(value.trim_matches(['\'', '"']));
        }
    }
    rendered
}

fn first_list_instance_key(tree: &DataTree) -> Option<String> {
    let mut pending = tree.roots();
    while let Some(node) = pending.pop() {
        let path = node.path().to_string();
        if let Some(predicate) = path.rsplit_once('[').map(|(_, predicate)| predicate)
            && let Some((_, value)) = predicate.split_once('=')
            && let Some(value) = value.strip_suffix(']')
        {
            return Some(value.trim_matches(['\'', '"']).to_owned());
        }
        pending.extend(node.children());
    }
    None
}

fn device_validation_error(
    device: &str,
    report: &nos_data::errors::ValidationReport,
    services: &[String],
    module_prefixes: &BTreeMap<String, String>,
) -> NorthError {
    let service_context = if services.is_empty() {
        String::new()
    } else {
        format!("; service {}", services.join(", "))
    };
    let mut message = format!(
        "device {device} configuration validation refused ({} error(s)){service_context}",
        report.errors.len()
    );
    for error in report.errors.iter().take(VALIDATION_DISPLAY_LIMIT) {
        message.push_str("\n  devices device ");
        message.push_str(device);
        message.push_str(" config ");
        message.push_str(&validation_show_path(&error.path, module_prefixes));
        message.push_str(": ");
        message.push_str(&error.message);
    }
    let omitted = report.errors.len().saturating_sub(VALIDATION_DISPLAY_LIMIT);
    if omitted > 0 {
        message.push_str(&format!("\n  … and {omitted} more"));
    }
    let path = report.errors.first().map(|error| {
        format!(
            "/ncs:devices/ncs:device[ncs:name='{device}']/ncs:config{}",
            error.path
        )
    });
    NorthError::Protocol {
        error_type: nos_north::errors::ErrorType::Application,
        label: nos_north::errors::ErrorLabel::OperationFailed,
        path,
        message,
        app_tag: None,
        info: Vec::new(),
    }
}

fn validation_report_message(prefix: &str, report: &nos_data::errors::ValidationReport) -> String {
    let mut message = format!("{prefix} ({} error(s))", report.errors.len());
    for error in report.errors.iter().take(VALIDATION_DISPLAY_LIMIT) {
        message.push_str(&format!("\n  {} : {}", error.path, error.message));
    }
    let omitted = report.errors.len().saturating_sub(VALIDATION_DISPLAY_LIMIT);
    if omitted > 0 {
        message.push_str(&format!("\n  … and {omitted} more"));
    }
    message
}

fn nano_instance_path(data: &DataTree) -> Option<nos_data::path::DataPath> {
    let root = data.roots().into_iter().next()?;
    if root.schema().module() == "tailf-ncs" && root.name() == "services" {
        return root.children().into_iter().next().map(|child| child.path());
    }
    Some(root.path())
}

fn instance_key(path: &nos_data::path::DataPath) -> Option<String> {
    match &path.steps().last()?.predicate {
        nos_data::path::Predicate::Keys(keys) => Some(
            keys.iter()
                .map(|(_, value)| value.as_str())
                .collect::<Vec<_>>()
                .join(","),
        ),
        nos_data::path::Predicate::DataValue(value) => Some(value.clone()),
        nos_data::path::Predicate::NoneValue => None,
    }
}

fn instance_key_matches(path: &nos_data::path::DataPath, key: &str) -> bool {
    use nos_data::path::Predicate;
    let Some(step) = path.steps().last() else {
        return false;
    };
    match &step.predicate {
        Predicate::Keys(keys) => {
            let values: Vec<_> = key.split(',').collect();
            keys.len() == values.len()
                && keys
                    .iter()
                    .zip(values)
                    .all(|((_, value), requested)| value == requested)
        }
        Predicate::DataValue(value) => value == key,
        Predicate::NoneValue => false,
    }
}

fn find_instance_by_key(
    memory: &ServiceMemory,
    point: &str,
    key: &str,
    schemas: &SchemaServices,
) -> Option<IdInstance> {
    let devices = schemas
        .by_device
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let packages = schemas
        .by_package
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    memory.instances().into_iter().find(|instance| {
        let Ok(path) = instance.path() else {
            return false;
        };
        if !instance_key_matches(&path, key) {
            return false;
        }
        devices.values().chain(packages.values()).any(|schema| {
            (0..path.steps().len()).any(|end| {
                let schema_path = nos_data::path::DataPath::from_steps(
                    path.steps()[..=end]
                        .iter()
                        .map(|step| {
                            nos_data::path::Step::new_value(
                                step.module.as_deref(),
                                &step.name,
                                nos_data::path::Predicate::NoneValue,
                            )
                        })
                        .collect(),
                );
                schema
                    .node(&schema_path.to_string())
                    .ok()
                    .and_then(|node| node.service_point())
                    .as_deref()
                    == Some(point)
            })
        })
    })
}

impl FournisseurSchemasService for SchemasFromServer<'_> {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        let id = match DeviceId::new(device) {
            Ok(id) => id,
            Err(error) => {
                tracing::error!(device, error = %error, "invalid device identifier for the service");
                return None;
            }
        };
        let (eq, ref profile) = match self.server.device_and_profile(&id) {
            Ok(device) => device,
            Err(error) => {
                tracing::error!(device, error = %error, "device or profile missing for the service");
                return None;
            }
        };
        match self.server.obtain_or_rebuild_schema(&eq, profile) {
            Ok(schema) => Some(schema),
            Err(error) => {
                tracing::error!(device, error = %error, "cannot build the device schema");
                None
            }
        }
    }
    fn profile(&self, device: &str) -> Option<String> {
        let id = match DeviceId::new(device) {
            Ok(id) => id,
            Err(error) => {
                tracing::error!(device, error = %error, "invalid device identifier for the service profile");
                return None;
            }
        };
        match self.server.device_and_profile(&id) {
            Ok((eq, _)) => Some(eq.profile),
            Err(error) => {
                tracing::error!(device, error = %error, "cannot read the device profile");
                None
            }
        }
    }
    fn devices(&self) -> Vec<String> {
        match Inventory::on(&self.server.store).list_entries() {
            Ok(devices) => devices
                .into_iter()
                .map(|eq| eq.id.to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            Err(error) => {
                tracing::error!(error = %error, "cannot read the inventory for services");
                Vec::new()
            }
        }
    }
}

impl nos_north::commands::UsersEngine for Server {
    fn list_users(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<String>, NorthError>> + Send {
        std::future::ready(
            crate::users_sync::read_authoritative_users(
                &self.store,
                &self.data.join("utilisateurs.json"),
            )
            .map(|base| base.list_entries()),
        )
    }

    async fn add_user(&self, name: &str, password: &str) -> Result<(), NorthError> {
        let name_owned = name.to_owned();
        let password_owned = password.to_owned();
        let shared_base = self
            .synced_users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let shared_auth = self
            .synced_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        crate::users_sync::mutate_users_replicated(
            Arc::clone(&self.store),
            self.data.join("utilisateurs.json"),
            self.cluster_node(),
            shared_base,
            shared_auth,
            "nos-server",
            &format!("aaa: add user {name}"),
            move |base| base.create(&name_owned, &password_owned),
        )
        .await
    }

    async fn delete_user(&self, name: &str) -> Result<(), NorthError> {
        let name_owned = name.to_owned();
        let shared_base = self
            .synced_users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let shared_auth = self
            .synced_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        crate::users_sync::mutate_users_replicated(
            Arc::clone(&self.store),
            self.data.join("utilisateurs.json"),
            self.cluster_node(),
            shared_base,
            shared_auth,
            "nos-server",
            &format!("aaa: delete user {name}"),
            move |base| base.delete(&name_owned),
        )
        .await
    }

    async fn change_user_password(&self, name: &str, password: &str) -> Result<(), NorthError> {
        let name_owned = name.to_owned();
        let password_owned = password.to_owned();
        let shared_base = self
            .synced_users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let shared_auth = self
            .synced_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        crate::users_sync::mutate_users_replicated(
            Arc::clone(&self.store),
            self.data.join("utilisateurs.json"),
            self.cluster_node(),
            shared_base,
            shared_auth,
            "nos-server",
            &format!("aaa: update password for {name}"),
            move |base| base.change_password(&name_owned, &password_owned),
        )
        .await
    }

    async fn add_user_key(&self, name: &str, openssh_key: &str) -> Result<(), NorthError> {
        let name_owned = name.to_owned();
        let key_owned = openssh_key.to_owned();
        let shared_base = self
            .synced_users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let shared_auth = self
            .synced_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        crate::users_sync::mutate_users_replicated(
            Arc::clone(&self.store),
            self.data.join("utilisateurs.json"),
            self.cluster_node(),
            shared_base,
            shared_auth,
            "nos-server",
            &format!("aaa: add public key for {name}"),
            move |base| base.add_public_key(&name_owned, &key_owned),
        )
        .await
    }

    async fn delete_user_key(&self, name: &str, fingerprint: &str) -> Result<(), NorthError> {
        let name_owned = name.to_owned();
        let fp_owned = fingerprint.to_owned();
        let shared_base = self
            .synced_users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let shared_auth = self
            .synced_auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        crate::users_sync::mutate_users_replicated(
            Arc::clone(&self.store),
            self.data.join("utilisateurs.json"),
            self.cluster_node(),
            shared_base,
            shared_auth,
            "nos-server",
            &format!("aaa: delete public key for {name}"),
            move |base| base.delete_public_key(&name_owned, &fp_owned),
        )
        .await
    }

    fn list_user_keys(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Result<Vec<String>, NorthError>> + Send {
        std::future::ready(
            crate::users_sync::read_authoritative_users(
                &self.store,
                &self.data.join("utilisateurs.json"),
            )
            .and_then(|base| base.public_keys(name)),
        )
    }
}

impl nos_north::commands::PackagesEngine for Server {
    fn list_packages(
        &self,
    ) -> impl std::future::Future<
        Output = Result<Vec<nos_north::commands::PackageSummary>, NorthError>,
    > + Send {
        let loader = self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        std::future::ready(
            loader
                .map(|loader| {
                    loader
                        .state()
                        .into_iter()
                        .map(|package| nos_north::commands::PackageSummary {
                            name: package.name,
                            version: package.version,
                            active: package.status == nos_compat::loader::PackageStatus::Active,
                            error: package.error.map(|error| error.to_string()),
                            warnings: package.warnings,
                            components: package
                                .components
                                .into_iter()
                                .map(|component| nos_north::commands::ComponentSummary {
                                    name: component.name,
                                    kind: component.kind.label().to_owned(),
                                    class_name: component.class_name,
                                    status: component.status.text().to_owned(),
                                })
                                .collect(),
                        })
                        .collect()
                })
                .ok_or_else(|| NorthError::Packages {
                    reason: "server not started".to_owned(),
                }),
        )
    }

    fn packages_ned_metadata(
        &self,
    ) -> impl std::future::Future<
        Output = Result<
            std::collections::BTreeMap<String, nos_north::commands::PackageNedMetadata>,
            NorthError,
        >,
    > + Send {
        let metadata = self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|loader| loader.set())
            .map(|set| {
                set.packages
                    .iter()
                    .filter_map(|package| {
                        package.meta.as_ref().map(|meta| {
                            let mut supported_ned_ids: Vec<String> = meta
                                .ned_id_supported
                                .iter()
                                .map(ToString::to_string)
                                .collect();
                            supported_ned_ids.extend(
                                meta.ned_id_expressions
                                    .iter()
                                    .map(|expression| format!("/{expression}/")),
                            );
                            let template_loading_mode = match meta.mode_templates {
                                nos_compat::meta_package::TemplateLoadingMode::Strict => "strict",
                                nos_compat::meta_package::TemplateLoadingMode::Releases => {
                                    "relaxed"
                                }
                            }
                            .to_owned();
                            (
                                package.state.name.clone(),
                                nos_north::commands::PackageNedMetadata {
                                    supported_ned_ids,
                                    template_loading_mode,
                                },
                            )
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        std::future::ready(Ok(metadata))
    }

    fn reload_packages(
        &self,
        force: bool,
    ) -> impl std::future::Future<Output = Result<nos_north::commands::PackagesReport, NorthError>> + Send
    {
        let loader = self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let daemon_active = self
            .bridge_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        let instances_by_package = if daemon_active {
            self.instances_by_package()
                .map_err(|error| NorthError::Packages {
                    reason: format!("reading service instances before reload : {error}"),
                })
        } else {
            Ok(BTreeMap::new())
        };
        async move {
            if !daemon_active {
                return Err(NorthError::Packages {
                    reason: "server not started".to_owned(),
                });
            }
            let loader = loader.ok_or_else(|| NorthError::Packages {
                reason: "server not started".to_owned(),
            })?;
            let instances_by_package = instances_by_package?;
            // Definitions in force before the reload: used to put a relaunched VM back if its
            // replacement does not start.
            let old_definitions = loader.definitions_vm();
            let report = loader
                .reload(&nos_compat::loader::ReloadOptions {
                    force,
                    instances_by_package,
                })
                .await
                .map_err(|error| NorthError::Packages {
                    reason: error.to_string(),
                })?;
            let bridge = self
                .bridge_j6
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .ok_or_else(|| NorthError::Packages {
                    reason: "server not started".to_owned(),
                })?;
            let packages_error = |error: nos_compat::errors::CompatError| NorthError::Packages {
                reason: error.to_string(),
            };
            let register_callbacks = |vms: &BTreeSet<String>| -> Result<(), NorthError> {
                for point in bridge.points_recorded() {
                    if vms.contains(point.vm.name()) {
                        let callback: Arc<dyn nos_services::servicepoint::ExternalServiceCallback> =
                            Arc::new(CallbackTraceAdapter(bridge.callback_for(&point.point)));
                        self.services_registry
                            .replace_external_callback(&point.point, callback)
                            .map_err(|error| NorthError::Packages {
                                reason: error.to_string(),
                            })?;
                    }
                }
                for nano in bridge.nano_services_recorded() {
                    if vms.contains(nano.vm.name()) {
                        let callback =
                            bridge.nano_callback_for(&nano.point, &nano.componenttype, &nano.state);
                        self.record_external_nano_callback(
                            &nano.point,
                            &nano.componenttype,
                            &nano.state,
                            callback,
                        );
                    }
                }
                Ok(())
            };
            let unregister_callbacks = |vms: &BTreeSet<String>| {
                for point in bridge.points_recorded() {
                    if vms.contains(point.vm.name()) {
                        let _ = self
                            .services_registry
                            .remove_external_callback(&point.point);
                    }
                }
            };
            let relaunched: BTreeSet<String> = report.vm_to_relaunch.iter().cloned().collect();
            let new_vms: BTreeSet<String> = report
                .vm_to_launch
                .iter()
                .filter(|vm| !relaunched.contains(*vm))
                .cloned()
                .collect();
            let new_definitions = loader.definitions_vm();

            // Step 1: start the brand-new VMs while the old ones keep serving. A failure stops what
            // this reload started and leaves every existing VM and callback untouched.
            let mut started: Vec<String> = Vec::new();
            for definition in new_definitions.iter().filter(|d| new_vms.contains(&d.name)) {
                match bridge.launch_vm(definition.clone()).await {
                    Ok(_) => started.push(definition.name.clone()),
                    Err(error) => {
                        // The failed VM stays registered (its supervisor would retry): stop it too.
                        started.push(definition.name.clone());
                        for name in &started {
                            let _ = bridge
                                .stop_vm(&nos_compat::python_bridge::IdVm::new(name))
                                .await;
                        }
                        return Err(packages_error(error));
                    }
                }
            }

            // Step 2: replace the modified VMs (same name: the old process must exit first). The
            // callbacks of a VM are unregistered only just before its replacement and re-registered
            // right after; if the replacement fails, the previous definition is started again.
            for name in &report.vm_to_relaunch {
                let one: BTreeSet<String> = std::iter::once(name.clone()).collect();
                unregister_callbacks(&one);
                let id = nos_compat::python_bridge::IdVm::new(name);
                let result = match bridge.stop_vm(&id).await {
                    Ok(()) => match new_definitions.iter().find(|d| &d.name == name) {
                        Some(definition) => bridge.launch_vm(definition.clone()).await.map(|_| ()),
                        None => Ok(()),
                    },
                    Err(error) => Err(error),
                };
                match result {
                    Ok(()) => {
                        register_callbacks(&one)?;
                    }
                    Err(error) => {
                        // Roll back: previous definition of this VM and VMs started in step 1.
                        if let Some(previous) = old_definitions.iter().find(|d| &d.name == name) {
                            let _ = bridge.stop_vm(&id).await;
                            if bridge.launch_vm(previous.clone()).await.is_ok() {
                                let _ = register_callbacks(&one);
                            }
                        }
                        for started_name in &started {
                            let _ = bridge
                                .stop_vm(&nos_compat::python_bridge::IdVm::new(started_name))
                                .await;
                        }
                        return Err(packages_error(error));
                    }
                }
            }

            // Step 3: the replacements are up; now retire the VMs that no package needs any more.
            let removed: BTreeSet<String> = report.vm_to_stop.iter().cloned().collect();
            unregister_callbacks(&removed);
            for vm in &report.vm_to_stop {
                let id = nos_compat::python_bridge::IdVm::new(vm);
                bridge.stop_vm(&id).await.map_err(packages_error)?;
            }

            // Step 4: publish the callbacks of the new VMs.
            register_callbacks(&new_vms)?;
            self.refresh_service_schemas_with_ned_identities();
            Ok(nos_north::commands::PackagesReport {
                results: report
                    .results
                    .into_iter()
                    .map(|r| nos_north::commands::PackageReloadResult {
                        name: r.name,
                        ok: r.ok,
                        error: r.error.map(|error| error.to_string()),
                    })
                    .collect(),
                added_items: u32::try_from(report.added_items.len()).unwrap_or(u32::MAX),
                removed_entries: u32::try_from(report.removed_entries.len()).unwrap_or(u32::MAX),
                modifies: u32::try_from(report.modifies.len()).unwrap_or(u32::MAX),
                warnings: report.warnings,
            })
        }
    }

    fn vms_state(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<nos_north::commands::VmSummary>, NorthError>> + Send
    {
        let bridge = self
            .bridge_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        std::future::ready(
            bridge
                .map(|bridge| {
                    bridge
                        .vms_state()
                        .into_iter()
                        .map(|vm| nos_north::commands::VmSummary {
                            name: vm.id.name().to_owned(),
                            status: vm.status.text().to_owned(),
                            relaunches: vm.relaunches,
                            packages: vm.packages,
                            last_error: vm
                                .last_error
                                .map(|e| format!("{} ({})", e.class_name, e.message)),
                            components: vm
                                .components
                                .into_iter()
                                .map(|c| nos_north::commands::VmComponentSummary {
                                    package: c.package,
                                    class_name: c.class_name,
                                    status: c.status.text().to_owned(),
                                })
                                .collect(),
                        })
                        .collect()
                })
                .ok_or_else(|| NorthError::Packages {
                    reason: "server not started".to_owned(),
                }),
        )
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) {
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_name = match path.file_name().and_then(|s| s.to_str()) {
        Some(name) => format!(".{name}.{}.{n}.tmp", std::process::id()),
        None => format!(".schema.{}.{n}.tmp", std::process::id()),
    };
    let tmp_path = path.with_file_name(temp_name);
    if let Err(e) = std::fs::write(&tmp_path, bytes) {
        tracing::warn!(
            path = %tmp_path.display(),
            error = %e,
            "failed to write the temporary schema library"
        );
        return;
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        tracing::warn!(
            source = %tmp_path.display(),
            target = %path.display(),
            error = %e,
            "failed to atomically rename the schema library"
        );
        if let Err(err_suppr) = std::fs::remove_file(&tmp_path) {
            tracing::warn!(
                path = %tmp_path.display(),
                error = %err_suppr,
                "failed to clean up the temporary schema file"
            );
        }
    }
}

fn encode_device_schema(capabilities: &[String], xml: &str) -> String {
    let mut out = String::from("<!--nos-capacites-v1\n");
    for cap in capabilities {
        for byte in cap.as_bytes() {
            if write!(&mut out, "{byte:02x}").is_err() {
                break;
            }
        }
        out.push('\n');
    }
    out.push_str("-->\n");
    out.push_str(xml);
    out
}

fn decode_device_schema(bytes: &[u8]) -> Option<(Vec<String>, &[u8])> {
    let text = std::str::from_utf8(bytes).ok()?;
    let remains = text.strip_prefix("<!--nos-capacites-v1\n")?;
    let (header, xml) = remains.split_once("-->\n")?;
    let mut capabilities = Vec::new();
    for line in header.lines() {
        if !line.len().is_multiple_of(2) {
            return None;
        }
        let mut bytes_cap = Vec::with_capacity(line.len() / 2);
        for i in (0..line.len()).step_by(2) {
            let b = u8::from_str_radix(&line[i..i + 2], 16).ok()?;
            bytes_cap.push(b);
        }
        let cap = String::from_utf8(bytes_cap).ok()?;
        capabilities.push(cap);
    }
    Some((capabilities, xml.as_bytes()))
}

impl SchemasProvider for Server {
    fn schema(&self, fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        self.schema_for_commit(&fingerprint)
    }
}

impl Engine for Server {
    fn author_by_default(&self) -> String {
        std::env::var("USER")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned())
    }

    fn list_devices(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<Device>, NorthError>> + Send {
        std::future::ready(
            Inventory::on(&self.store)
                .list_entries()
                .map_err(|e| NorthError::Device(Box::new(e))),
        )
    }

    fn add_device(
        &self,
        device: Device,
        author: &str,
    ) -> impl std::future::Future<Output = Result<CommitNumber, NorthError>> + Send {
        let profiles = self.profile_names();
        let outcome = match self.check_adapter_profile(&device.id, &device.profile) {
            Err(error) => Err(NorthError::Device(error)),
            Ok(()) => Inventory::on(&self.store)
                .add(device, &profiles, author, now())
                .map_err(|e| NorthError::Device(Box::new(e))),
        };
        std::future::ready(outcome)
    }

    fn add_device_with_ned_id(
        &self,
        device: Device,
        raw_ned_id: &str,
        author: &str,
    ) -> impl std::future::Future<Output = Result<CommitNumber, NorthError>> + Send {
        let id = device.id.clone();
        let outcome = self.canonical_ned_id(raw_ned_id).and_then(|ned_id| {
            self.check_adapter_profile(&device.id, &device.profile)
                .map_err(NorthError::Device)?;
            let profiles = self.profile_names();
            let result = Inventory::on(&self.store)
                .add_with_ned_id(device, &ned_id, &profiles, author, now())
                .map_err(|error| NorthError::Device(Box::new(error)))?;
            self.set_service_ned_id(&id, Some(&ned_id));
            Ok(result)
        });
        std::future::ready(outcome)
    }

    fn set_device_ned_id(
        &self,
        id: &DeviceId,
        raw_ned_id: &str,
        author: &str,
    ) -> impl std::future::Future<Output = Result<Option<CommitNumber>, NorthError>> + Send {
        let outcome = self.canonical_ned_id(raw_ned_id).and_then(|ned_id| {
            let changed = Inventory::on(&self.store)
                .set_ned_id(id, Some(&ned_id), author, now())
                .map_err(|error| NorthError::Device(Box::new(error)))?;
            self.set_service_ned_id(id, Some(&ned_id));
            Ok(changed)
        });
        std::future::ready(outcome)
    }

    fn remove_device(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl std::future::Future<Output = Result<CommitNumber, NorthError>> + Send {
        let outcome = Inventory::on(&self.store)
            .remove(id, author, now())
            .map_err(|e| NorthError::Device(Box::new(e)));
        if outcome.is_ok() {
            self.lock_schemas().by_device.remove(id);
            self.set_service_ned_id(id, None);
            let path = self.schema_device_path(id);
            if let Err(e) = std::fs::remove_file(&path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(
                    device = %id,
                    path = %path.display(),
                    error = %e,
                    "failed to delete the schema library of the removed device"
                );
            }
        }
        std::future::ready(outcome)
    }

    fn load_models(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl std::future::Future<Output = Result<Arc<YangContext>, NorthError>> + Send {
        self.load_models_internal(id, author)
    }

    fn models(
        &self,
        id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<Arc<YangContext>, NorthError>> + Send {
        let res = self
            .device_and_profile(id)
            .and_then(|(eq, profile)| self.obtain_or_rebuild_schema(&eq, &profile))
            .map_err(NorthError::Device);
        std::future::ready(res)
    }

    fn sync_from(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl std::future::Future<Output = Result<SyncReport, NorthError>> + Send {
        self.sync_from_internal(id, author)
    }

    fn close_transactions(
        &self,
        id: &DeviceId,
        author: &str,
        reason: &str,
    ) -> impl std::future::Future<Output = Result<Vec<CommitNumber>, NorthError>> + Send {
        let res =
            nos_txn::tracked::close_transactions_unfinished(&self.store, id, author, now(), reason)
                .map(|commits| {
                    // `sync_from` has already called `close_transactions_unfinished` (idempotent
                    // operation) and recorded the closed commits in `recent_closures`. When
                    // `Command::SyncFrom` calls `close_transactions` with the reason `"sync-from <id>"`,
                    // this second call finds nothing more to close (`commits.is_empty()`) and is given
                    // `recent_closures` so that the CLI output reports the closed transactions.
                    let recent_entries = self.lock_schemas().recent_closures.remove(id);
                    if commits.is_empty() && reason.starts_with("sync-from ") {
                        recent_entries.unwrap_or_default()
                    } else {
                        commits
                    }
                })
                .map_err(|e| NorthError::Transaction(Box::new(e)));
        std::future::ready(res)
    }

    fn transactions_to_resolve(
        &self,
        id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<Vec<UnfinishedTransaction>, NorthError>> + Send
    {
        std::future::ready(
            nos_txn::tracked::unfinished_transactions(&self.store, Some(id))
                .map_err(|e| NorthError::Transaction(Box::new(e))),
        )
    }

    fn verify_drifts(
        &self,
        id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<DriftReport, NorthError>> + Send {
        self.verify_internal_drifts(id)
    }

    fn drift_detail(
        &self,
        id: &DeviceId,
    ) -> impl std::future::Future<Output = Option<String>> + Send {
        self.adapter_drift_detail(id)
    }

    fn read_config(
        &self,
        id: &DeviceId,
        version: Option<CommitNumber>,
    ) -> impl std::future::Future<Output = Result<Option<DataTree>, NorthError>> + Send {
        std::future::ready(self.read_internal_config(id, version))
    }

    fn compute_plan(
        &self,
        id: &DeviceId,
        target: ModificationTarget,
    ) -> impl std::future::Future<Output = Result<Plan, NorthError>> + Send {
        std::future::ready(self.compute_plan_internal(id, target))
    }

    fn apply_plan(
        &self,
        plan: &Plan,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl std::future::Future<Output = Result<ApplicationReport, NorthError>> + Send {
        self.apply_plan_internal(plan, fingerprint, message, author)
    }

    fn log(
        &self,
        device: Option<&DeviceId>,
    ) -> impl std::future::Future<Output = Result<Vec<CommitSummary>, NorthError>> + Send {
        std::future::ready(
            self.store
                .log(&LogFilter {
                    device: device.cloned(),
                    ..LogFilter::default()
                })
                .map_err(|e| NorthError::Storage(Box::new(e))),
        )
    }

    fn detail_commit(
        &self,
        number_value: CommitNumber,
    ) -> impl std::future::Future<Output = Result<Option<DetailCommit>, NorthError>> + Send {
        std::future::ready(
            self.store
                .detail_commit(number_value, self)
                .map_err(|e| NorthError::Storage(Box::new(e))),
        )
    }
}

impl crate::lsa_wiring::LowerTargets for Server {
    fn connection(
        &self,
        device: &DeviceId,
    ) -> Result<(nos_connect::netconf_transport::SshTarget, DeviceProfile), String> {
        use nos_devices::inventory::CredentialsSource;
        let (record, ref profile) = self
            .device_and_profile(device)
            .map_err(|error| describe_failure(&error))?;
        // The credentials are read here, at the moment of the connection: they never travel through
        // the configuration, the map or a log. Errors name a variable, never a value.
        let target = match &record.identifiers {
            CredentialsSource::Environment { .. } => Inventory::ssh_target(&record),
            CredentialsSource::Digits(_) => {
                let key = self
                    .effective_master_key()
                    .map_err(|error| describe_failure(&error))?
                    .ok_or_else(|| {
                        "the credentials of the lower node are encrypted and no master key is configured"
                            .to_owned()
                    })?;
                Inventory::ssh_target_with(&record, &key)
            }
            CredentialsSource::Authgroup(_) => {
                let key = self
                    .effective_master_key()
                    .map_err(|error| describe_failure(&error))?;
                Inventory::on(&self.store).resolve_ssh_target(&record, key.as_deref(), None)
            }
        }
        .map_err(|error| describe_failure(&error))?;
        Ok((
            target,
            self.profile_for_device(&record, profile)
                .map_err(|error| describe_failure(&error))?,
        ))
    }

    fn devices(&self) -> Result<Vec<Device>, String> {
        Inventory::on(&self.store)
            .list_entries()
            .map_err(|error| describe_failure(&error))
    }
}

impl DeviceProvider for Server {
    fn schema(&self, device: &Device) -> Result<Arc<YangContext>, nos_txn::errors::TxnError> {
        let profiles_guard = self.profiles.read().unwrap_or_else(PoisonError::into_inner);
        let profile = profiles_guard.obtain(&device.profile).ok_or_else(|| {
            nos_txn::errors::TxnError::Device(Box::new(DeviceError::UnknownProfile {
                profile: device.profile.clone(),
                known_items: profiles_guard
                    .names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            }))
        })?;
        self.obtain_or_rebuild_schema(device, profile)
            .map_err(nos_txn::errors::TxnError::Device)
    }

    fn settings(
        &self,
        device: &Device,
    ) -> Result<nos_connect::profile::EffectiveSettings, nos_txn::errors::TxnError> {
        let profiles_guard = self.profiles.read().unwrap_or_else(PoisonError::into_inner);
        let profile = profiles_guard.obtain(&device.profile).ok_or_else(|| {
            nos_txn::errors::TxnError::Device(Box::new(DeviceError::UnknownProfile {
                profile: device.profile.clone(),
                known_items: profiles_guard
                    .names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            }))
        })?;
        if adapter_settings(profile).is_some() {
            return Ok(adapter_effective_settings(profile));
        }
        let profile = self
            .profile_for_device(device, profile)
            .map_err(nos_txn::errors::TxnError::Device)?;
        device
            .offline_settings(&profile)
            .map_err(|e| nos_txn::errors::TxnError::Device(Box::new(e)))
    }
}

impl ReturnVerifier for Server {
    fn verify_freshness(
        &self,
        returns: &[ReturnTarget],
    ) -> Result<Vec<ReturnTarget>, nos_txn::errors::TxnError> {
        if returns.is_empty() {
            return Ok(Vec::new());
        }
        let preparation = self
            .return_prepared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(preparation) = preparation else {
            let Some(returned) = returns.first() else {
                return Ok(Vec::new());
            };
            return Err(nos_txn::errors::TxnError::TransactionConflict {
                device: returned.device.clone(),
                base: returned.base,
                present: None,
                branches: Vec::new(),
            });
        };
        preparation
            .verify_freshness(&self.store, self)
            .map(|targets| {
                targets
                    .into_iter()
                    .map(|c| ReturnTarget {
                        device: c.device,
                        base: c.base,
                        target: c.target,
                    })
                    .collect()
            })
            .map_err(nos_txn::errors::TxnError::Storage)
    }
}

impl Server {
    /// Plans a transaction on `targets`, with annexes (`None`: removal) written in the same commit.
    async fn schedule_transaction_with_annexes(
        &self,
        targets: Vec<(DeviceId, ModificationTarget)>,
        confirmed: Option<std::time::Duration>,
        persist: Option<String>,
        annexes: &[AnnexWrite],
    ) -> Result<nos_txn::transaction::PlanTransaction, NorthError> {
        let start = std::time::Instant::now();
        for (id, _) in &targets {
            self.ensure_device_ready(id, "commit").await?;
        }
        let connector = NetconfConnector::new();
        let clock = SystemClock;
        let mut context =
            TransactionContext::new(&self.store, &connector, &self.locks, self, &clock)
                .with_audit(&self.audit_log)
                .with_settings(self.settings.clone());
        let key = self.effective_master_key()?;
        if let Some(key) = key.as_deref() {
            context = context.with_master_key(key);
        }
        let ids: Vec<DeviceId> = targets.iter().map(|(id, _)| id.clone()).collect();
        if let Some(participants) = self.adapter_participants(&ids).await? {
            context = context.with_participants(participants);
        }
        let mut transaction =
            Transaction::new_value().avec_allow_best_effort(self.adapters_allow_best_effort());
        for (id, target) in targets {
            transaction
                .modify(id, target)
                .map_err(|e| NorthError::Transaction(Box::new(e)))?;
        }
        for (key, bytes) in annexes {
            match bytes {
                Some(bytes) => transaction.write_annex(key, bytes.clone()),
                None => transaction.remove_annex(key),
            }
        }
        let options = OptionsTransaction {
            confirmed,
            persist,
            ..OptionsTransaction::new_items("nos-server", "")
        };
        let plan_result = transaction.schedule(&context, &options);
        crate::observability::observe_step_j2(start.elapsed());
        let plan = plan_result.map_err(|e| NorthError::Transaction(Box::new(e)))?;
        self.transactions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(plan.id, transaction);
        Ok(plan)
    }
}

impl TransactionsEngine for Server {
    async fn schedule_transaction(
        &self,
        targets: Vec<(DeviceId, ModificationTarget)>,
        confirmed: Option<std::time::Duration>,
        persist: Option<String>,
    ) -> Result<nos_txn::transaction::PlanTransaction, NorthError> {
        self.schedule_transaction_with_annexes(targets, confirmed, persist, &[])
            .await
    }

    async fn apply_transaction(
        &self,
        plan: &nos_txn::transaction::PlanTransaction,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> Result<nos_txn::transaction::TransactionReport, NorthError> {
        let start = std::time::Instant::now();
        let connector = self.fenced_connector(NetconfConnector::new())?;
        let clock = SystemClock;
        let rules_actor = crate::operations_j7::actor_for_author(author)
            .or_else(|| crate::operations_j7::actor_for_author("nos-server"));
        let mut context =
            TransactionContext::new(&self.store, &connector, &self.locks, self, &clock)
                .with_audit(&self.audit_log)
                .with_settings(self.settings.clone())
                .with_return_verifier(self);
        if let Some(actor) = rules_actor.as_ref() {
            context = self.with_security_rules(context, actor, plan);
        }
        let key = self.effective_master_key()?;
        if let Some(key) = key.as_deref() {
            context = context.with_master_key(key);
        }
        let ids: Vec<DeviceId> = plan
            .devices
            .iter()
            .map(|device| device.plan.device.clone())
            .collect();
        if let Some(participants) = self.adapter_participants(&ids).await? {
            context = context.with_participants(participants);
        }
        let options = OptionsTransaction {
            author: author.to_owned(),
            message: message.to_owned(),
            fingerprint_expected: fingerprint,
            confirmed: plan.confirmed,
            persist: Some(plan.token.clone()),
        };
        let transaction = self
            .transactions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&plan.id)
            .ok_or_else(|| NorthError::Usage {
                message: "the transaction plan does not belong to this server invocation"
                    .to_owned(),
            })?;
        let outcome = transaction
            .apply(&context, plan, &options)
            .await
            .map_err(|e| NorthError::Transaction(Box::new(e)));
        crate::observability::observe_step_j2(start.elapsed());
        if matches!(
            &outcome,
            Ok(report)
                if matches!(
                    report.outcome,
                    nos_txn::transaction::TransactionResult::WasApplied { .. }
                )
        ) {
            self.git_export_notify.notify_one();
        }
        outcome
    }

    async fn confirm_transaction(
        &self,
        id: Option<nos_txn::tracked::IdTransaction>,
        persist_id: Option<&str>,
        message: Option<&str>,
        author: &str,
    ) -> Result<ConfirmationReport, NorthError> {
        let connector = self.fenced_connector(NetconfConnector::new())?;
        let clock = SystemClock;
        let mut ctx = TransactionContext::new(&self.store, &connector, &self.locks, self, &clock)
            .with_audit(&self.audit_log)
            .with_settings(self.settings.clone());
        let key = self.effective_master_key()?;
        if let Some(key) = key.as_deref() {
            ctx = ctx.with_master_key(key);
        }
        let identifier = self
            .transaction_states()
            .await?
            .into_iter()
            .find(|state| persist_id.is_none_or(|token| state.brand.token == token))
            .map(|state| state.brand.id);
        let message_text =
            identifier.map(|id| format!("{} [transaction {id}]", message.unwrap_or("confirm")));
        let mut options = OptionsConfirmation::new_items(author);
        options.persist_id = persist_id.map(str::to_owned);
        options.message = message_text;
        nos_txn::confirmed::confirm(&ctx, id, &options)
            .await
            .map_err(|e| NorthError::Transaction(Box::new(e)))
    }

    async fn cancel_transaction(
        &self,
        id: Option<nos_txn::tracked::IdTransaction>,
        persist_id: Option<&str>,
        author: &str,
    ) -> Result<ConfirmationReport, NorthError> {
        self.cancel_transaction_with_message(id, persist_id, "cancel confirmation", author)
            .await
    }
    fn transaction_states(
        &self,
    ) -> impl std::future::Future<
        Output = Result<Vec<nos_txn::confirmed::ConfirmationInProgress>, NorthError>,
    > + Send {
        std::future::ready(
            nos_txn::confirmed::confirmations_state(&self.store, Timestamp(SystemClock.now().0))
                .map_err(|e| NorthError::Transaction(Box::new(e))),
        )
    }

    async fn resume_transactions(
        &self,
        author: &str,
        overwrite: bool,
    ) -> Result<nos_txn::transaction::ResumptionReport, NorthError> {
        let connector = NetconfConnector::new();
        let clock = SystemClock;
        let mut ctx = TransactionContext::new(&self.store, &connector, &self.locks, self, &clock)
            .with_audit(&self.audit_log)
            .with_settings(self.settings.clone())
            .with_return_verifier(self);
        let key = self.effective_master_key()?;
        if let Some(key) = key.as_deref() {
            ctx = ctx.with_master_key(key);
        }
        nos_txn::transaction::resume_transactions(&ctx, author, overwrite)
            .await
            .map_err(|e| NorthError::Transaction(Box::new(e)))
    }

    fn modify_device(
        &self,
        id: &DeviceId,
        modification: nos_devices::inventory::DeviceModification,
        author: &str,
    ) -> impl std::future::Future<Output = Result<Option<CommitNumber>, NorthError>> + Send {
        let profiles = self.profile_names();
        std::future::ready(
            Inventory::on(&self.store)
                .modify(id, modification, &profiles, author, now())
                .map_err(|e| NorthError::Device(Box::new(e))),
        )
    }

    fn modify_device_with_ned_id(
        &self,
        id: &DeviceId,
        modification: nos_devices::inventory::DeviceModification,
        raw_ned_id: &str,
        author: &str,
    ) -> impl std::future::Future<Output = Result<Option<CommitNumber>, NorthError>> + Send {
        let outcome = self.canonical_ned_id(raw_ned_id).and_then(|ned_id| {
            let profiles = self.profile_names();
            let inventory = Inventory::on(&self.store);
            let result = inventory
                .modify_and_set_ned_id(id, modification, &ned_id, &profiles, author, now())
                .map_err(|error| NorthError::Device(Box::new(error)))?;
            self.set_service_ned_id(id, Some(&ned_id));
            Ok(result)
        });
        std::future::ready(outcome)
    }

    async fn record_credentials(
        &self,
        id: &DeviceId,
        var_user: &str,
        var_password: &str,
        author: &str,
    ) -> Result<CommitNumber, NorthError> {
        let user = std::env::var(var_user)
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                NorthError::Device(Box::new(DeviceError::AbsentCredentials {
                    device: id.clone(),
                    variable: var_user.to_owned(),
                }))
            })?;
        let password = std::env::var(var_password)
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                NorthError::Device(Box::new(DeviceError::AbsentCredentials {
                    device: id.clone(),
                    variable: var_password.to_owned(),
                }))
            })?;
        let key = MasterKey::from_environment().map_err(|e| NorthError::Device(Box::new(e)))?;
        let digits = nos_devices::identifiers::encrypt(&user, &password, &key, id)
            .map_err(|e| NorthError::Device(Box::new(e)))?;
        let modification = nos_devices::inventory::DeviceModification {
            identifiers: Some(nos_devices::inventory::CredentialsSource::Digits(digits)),
            ..Default::default()
        };
        Inventory::on(&self.store)
            .modify(id, modification, &self.profile_names(), author, now())
            .map_err(|e| NorthError::Device(Box::new(e)))?
            .ok_or_else(|| NorthError::Usage {
                message: "recording the credentials created no commit".to_owned(),
            })
    }

    fn read_config_a(
        &self,
        id: &DeviceId,
        instant: Timestamp,
    ) -> impl std::future::Future<Output = Result<Option<DataTree>, NorthError>> + Send {
        let res = self
            .device_and_profile(id)
            .map_err(NorthError::Device)
            .and_then(|(eq, profile)| {
                self.obtain_or_rebuild_schema(&eq, &profile)
                    .map_err(NorthError::Device)
                    .and_then(|schema| {
                        self.store
                            .read_version_a(id, instant, &schema)
                            .map_err(|e| NorthError::Storage(Box::new(e)))
                    })
            });
        std::future::ready(res)
    }

    fn log_filter(
        &self,
        filter: &HistoryFilter,
    ) -> impl std::future::Future<Output = Result<Vec<CommitSummary>, NorthError>> + Send {
        let f = TimeFilter {
            since: filter.since,
            until: filter.until,
            device: filter.device.clone(),
            author: filter.author.clone(),
            limit: filter.limit,
            ..Default::default()
        };
        std::future::ready(
            self.store
                .versions_between(&f)
                .map_err(|e| NorthError::Storage(Box::new(e))),
        )
    }

    fn history_of_path(
        &self,
        filter: &HistoryFilter,
    ) -> impl std::future::Future<Output = Result<Vec<nos_north::commands::LinePath>, NorthError>> + Send
    {
        let outcome = match (filter.device.as_ref(), filter.path.as_ref()) {
            (Some(id), Some(path)) => self
                .store
                .history_path(
                    id,
                    path,
                    &TimeFilter {
                        since: filter.since,
                        until: filter.until,
                        author: filter.author.clone(),
                        limit: filter.limit,
                        ..Default::default()
                    },
                    self,
                )
                .map(|lines| {
                    lines
                        .into_iter()
                        .map(|l| LinePath {
                            commit: l.commit,
                            nature: match l.nature {
                                nos_store::history_log::ChangeNature::Creation => {
                                    ChangeNature::Creation
                                }
                                nos_store::history_log::ChangeNature::Modification => {
                                    ChangeNature::Modification
                                }
                                nos_store::history_log::ChangeNature::Deletion => {
                                    ChangeNature::Deletion
                                }
                            },
                        })
                        .collect()
                })
                .map_err(|e| NorthError::Storage(Box::new(e))),
            _ => Err(NorthError::Usage {
                message: "history --path requires --device and --path".to_owned(),
            }),
        };
        std::future::ready(outcome)
    }

    fn prepare_return(
        &self,
        target: CommitNumber,
        devices: &[DeviceId],
    ) -> impl std::future::Future<Output = Result<nos_north::commands::PreparedRollback, NorthError>>
    + Send {
        let scope = if devices.is_empty() {
            nos_store::returned::ReturnScope::All
        } else {
            nos_store::returned::ReturnScope::Devices(devices.to_vec())
        };
        let outcome = self
            .store
            .prepare_return(target, &scope, self)
            .map(|p| {
                *self
                    .return_prepared
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(p.clone());
                nos_north::commands::PreparedRollback {
                    target: p.commit_target,
                    blocks: p
                        .devices
                        .into_iter()
                        .map(|e| ReturnTarget {
                            device: e.device,
                            base: e.current_version,
                            target: e.target,
                        })
                        .collect(),
                    ignored_fields: p
                        .ignored_fields
                        .into_iter()
                        .map(|i| {
                            (
                                i.device,
                                match i.reason {
                                    nos_store::returned::IgnoreReason::WithoutTargetConfig => {
                                        "no configuration at the target version".to_owned()
                                    }
                                    nos_store::returned::IgnoreReason::RemovedFrom => {
                                        "device removed since".to_owned()
                                    }
                                },
                            )
                        })
                        .collect(),
                }
            })
            .map_err(|e| NorthError::Storage(Box::new(e)));
        std::future::ready(outcome)
    }
}

// ------------------------------------------------------------------------------------------------
// Adapters (J11): packages, supervised processes, notifications, metrics
// ------------------------------------------------------------------------------------------------

/// What the server keeps for adapter devices. It exists only when the configuration has an
/// `adapters` section; without it, nothing here runs and nothing is created on disk.
struct AdaptersRuntime {
    shared: Arc<AdaptersShared>,
    event_sink: Arc<AdapterEventSink>,
    /// Keeps the metrics provider alive as long as the server (the registry holds it weakly).
    _measures: Arc<crate::observability::AdapterMeasureSource>,
}

/// State shared by the adapter operations and the notification sinks. Dropping it (with the
/// server) drops the supervisor, which stops every adapter process.
struct AdaptersShared {
    config: AdaptersConfig,
    catalog: AdapterCatalog,
    store: Arc<Store>,
    alarms: Arc<nos_devices::alarms::AlarmTable>,
    /// Started on first use: no process, socket or directory exists before a device needs one.
    registry: tokio::sync::OnceCell<Arc<AdapterRegistry>>,
    hub: NotificationHub,
    schemas: Mutex<BTreeMap<String, Arc<YangContext>>>,
    streams: tokio::sync::Mutex<BTreeMap<String, AttachedStream>>,
    counters: Mutex<BTreeMap<String, PackageCounters>>,
}

/// Notification stream attached for one package: the adapter instance and the devices it covers.
struct AttachedStream {
    backend: usize,
    devices: BTreeSet<DeviceId>,
}

/// Counters that must not go back when a process or a stream is replaced.
#[derive(Default)]
struct PackageCounters {
    lost_streams: u64,
    dropped_closed: u64,
    restarts_base: u64,
    restarts_seen: u64,
}

/// Everything needed to talk to the adapter of one device.
struct AdapterDevice {
    shared: Arc<AdaptersShared>,
    package: String,
    target: ConnectionTarget,
    refs: CredentialRefs,
    digits: Option<nos_devices::identifiers::EncryptedCredentials>,
    schema: Arc<YangContext>,
}

const GNMI_DIGITS_USER_KEY: &str = "__nos_gnmi_digits_user__";
const GNMI_DIGITS_PASS_KEY: &str = "__nos_gnmi_digits_password__";

struct DigitsStoredParticipant {
    inner: Arc<nos_adapter::participant::AdapterParticipant>,
    backend: Arc<dyn AdapterBackend>,
    schema: Arc<YangContext>,
    store: Arc<Store>,
    device: DeviceId,
}

impl DigitsStoredParticipant {
    fn out_of_sync(&self, reason: String) -> nos_txn::errors::ExternalTxnError {
        nos_txn::errors::ExternalTxnError::ExternalOutOfSync {
            device: self.device.clone(),
            reason,
        }
    }

    async fn in_sync(&self) -> Result<bool, nos_txn::errors::ExternalTxnError> {
        let mut report = nos_adapter::sync::check_sync(
            &*self.backend,
            &self.device,
            &self.schema,
            &self.store,
            false,
            false,
        )
        .await
        .map_err(|error| self.out_of_sync(error.to_string()))?;
        if report.status == nos_adapter::sync::CheckSyncStatus::Unsupported {
            report = nos_adapter::sync::check_sync(
                &*self.backend,
                &self.device,
                &self.schema,
                &self.store,
                true,
                false,
            )
            .await
            .map_err(|error| self.out_of_sync(error.to_string()))?;
        }
        match report.status {
            nos_adapter::sync::CheckSyncStatus::InSync => Ok(true),
            nos_adapter::sync::CheckSyncStatus::OutOfSync => Ok(false),
            nos_adapter::sync::CheckSyncStatus::Unknown => {
                Err(self.out_of_sync("never synchronized: run sync-from".to_owned()))
            }
            nos_adapter::sync::CheckSyncStatus::Unsupported
            | nos_adapter::sync::CheckSyncStatus::Locked
            | nos_adapter::sync::CheckSyncStatus::Error => Err(self.out_of_sync(
                report
                    .reason
                    .unwrap_or_else(|| "the sync state cannot be decided".to_owned()),
            )),
        }
    }
}

impl nos_txn::participant::ExternalParticipant for DigitsStoredParticipant {
    fn device(&self) -> &DeviceId {
        &self.device
    }

    fn guarantee(&self) -> nos_txn::participant::Guarantee {
        self.inner.guarantee()
    }

    fn check_in_sync(
        &self,
    ) -> nos_txn::participant::ParticipantFuture<'_, Result<bool, nos_txn::errors::ExternalTxnError>>
    {
        Box::pin(self.in_sync())
    }

    fn prepare<'a>(
        &'a self,
        tx_id: nos_txn::tracked::IdTransaction,
        desired: &'a DataTree,
        diff: &'a nos_data::diff::Difference,
        dry_run: bool,
    ) -> nos_txn::participant::ParticipantFuture<
        'a,
        Result<nos_txn::participant::PreparedExternal, nos_txn::errors::ExternalTxnError>,
    > {
        self.inner.prepare(tx_id, desired, diff, dry_run)
    }

    fn commit<'a>(
        &'a self,
        tx_id: nos_txn::tracked::IdTransaction,
        prepared: &'a nos_txn::participant::PreparedExternal,
    ) -> nos_txn::participant::ParticipantFuture<
        'a,
        Result<nos_txn::participant::CommitExternal, nos_txn::errors::ExternalTxnError>,
    > {
        self.inner.commit(tx_id, prepared)
    }

    fn abort<'a>(
        &'a self,
        tx_id: nos_txn::tracked::IdTransaction,
        prepared: &'a nos_txn::participant::PreparedExternal,
    ) -> nos_txn::participant::ParticipantFuture<'a, Result<(), nos_txn::errors::ExternalTxnError>>
    {
        self.inner.abort(tx_id, prepared)
    }

    fn revert<'a>(
        &'a self,
        tx_id: nos_txn::tracked::IdTransaction,
        committed: &'a nos_txn::participant::CommitExternal,
    ) -> nos_txn::participant::ParticipantFuture<'a, Result<(), nos_txn::errors::ExternalTxnError>>
    {
        self.inner.revert(tx_id, committed)
    }

    fn read_config<'a>(
        &'a self,
        schema: &'a Arc<YangContext>,
    ) -> nos_txn::participant::ParticipantFuture<
        'a,
        Result<Option<DataTree>, nos_txn::errors::ExternalTxnError>,
    > {
        self.inner.read_config(schema)
    }

    fn read_fingerprint(
        &self,
    ) -> nos_txn::participant::ParticipantFuture<
        '_,
        Result<Option<String>, nos_txn::errors::ExternalTxnError>,
    > {
        self.inner.read_fingerprint()
    }
}

struct CombinedParticipantRegistry {
    base: Option<Arc<dyn nos_txn::participant::ParticipantRegistry>>,
    direct: BTreeMap<DeviceId, Arc<dyn nos_txn::participant::ExternalParticipant>>,
}

impl nos_txn::participant::ParticipantRegistry for CombinedParticipantRegistry {
    fn participant_for(
        &self,
        device: &DeviceId,
    ) -> Option<Arc<dyn nos_txn::participant::ExternalParticipant>> {
        self.direct
            .get(device)
            .cloned()
            .or_else(|| self.base.as_ref().and_then(|b| b.participant_for(device)))
    }
}

/// The host key fingerprint the inventory holds for a device, in the OpenSSH `SHA256:...` form that
/// NETCONF sessions also use. `None` when the device has none: the built-in adapters then refuse SSH.
fn host_fingerprint_of(device: &Device) -> Option<String> {
    let fingerprint = device.fingerprint_host.trim();
    (!fingerprint.is_empty()).then(|| fingerprint.to_owned())
}

/// Name of the built-in adapter package that serves the profiles with a `gnmi` transport.
const GNMI_ADAPTER_PACKAGE: &str = "gnmi";

/// The adapter settings of a profile: those of its `adapter` transport, or, for a profile with a
/// `gnmi` transport, the settings of the built-in `gnmi` package derived from the gNMI parameters
/// (the credentials come from the inventory, see `adapter_of`).
fn adapter_settings(profile: &DeviceProfile) -> Option<Cow<'_, ProfileAdapterSettings>> {
    profile
        .extensions
        .transports
        .iter()
        .find_map(|transport| match transport {
            ProfileTransport::Adapter(settings) => Some(Cow::Borrowed(settings)),
            ProfileTransport::Gnmi(parameters) => {
                Some(Cow::Owned(gnmi_adapter_settings(parameters)))
            }
            _ => None,
        })
}

/// Settings of the built-in `gnmi` adapter for the gNMI parameters of a profile.
fn gnmi_adapter_settings(
    parameters: &nos_connect::profile::GnmiProfileParameters,
) -> ProfileAdapterSettings {
    let settings = nos_adapter::builtin::gnmi::profile_settings(
        &parameters.encoding.name().to_ascii_lowercase(),
        parameters.origin.as_text(),
        &parameters.read_paths,
        &parameters.required_models,
        parameters.target.as_deref(),
    );
    ProfileAdapterSettings {
        package: GNMI_ADAPTER_PACKAGE.to_owned(),
        port: Some(parameters.port),
        settings,
        credential_refs: BTreeMap::new(),
    }
}

/// Transaction settings of an adapter device: the adapter owns the write sequence, so only the
/// comparison rules of the profile matter.
fn adapter_effective_settings(profile: &DeviceProfile) -> nos_connect::profile::EffectiveSettings {
    nos_connect::profile::EffectiveSettings {
        target: profile.target_datastore,
        acquire_lock: false,
        validate: false,
        deletion: profile.deletion,
        default_operation: profile.default_operation,
        defaults_mode: profile
            .defaults_mode
            .unwrap_or(nos_data::defaults::DefaultMode::Explicit),
        read_filters: profile.read_filters.clone(),
        strict_read_schema: profile.strict_read_schema,
    }
}

/// Error shown to the operator for a failed adapter call. No credential value can be in it.
fn adapter_north_error(id: &DeviceId, error: &AdapterError) -> NorthError {
    match error {
        AdapterError::MissingCredentialVar { variable } => {
            NorthError::Device(Box::new(DeviceError::AbsentCredentials {
                device: id.clone(),
                variable: variable.clone(),
            }))
        }
        other => NorthError::Device(Box::new(DeviceError::from_connection(
            id.clone(),
            nos_connect::errors::ConnectionError::DeniedOperation {
                reason: other.to_string(),
            },
        ))),
    }
}

/// `true` for the failures that mean "the adapter or the device cannot be reached".
fn adapter_connection_lost(error: &AdapterError) -> bool {
    matches!(
        error,
        AdapterError::Unavailable { .. }
            | AdapterError::StartFailed { .. }
            | AdapterError::Timeout { .. }
            | AdapterError::Unreachable { .. }
            | AdapterError::NotConnected { .. }
    )
}

fn adapter_alarm_key(device: &DeviceId, identity: &str) -> nos_devices::alarms::AlarmKey {
    nos_devices::alarms::AlarmKey {
        device: device.clone(),
        managed_object: nos_devices::alarms::ManagedObject::Text(device.as_str().to_owned()),
        alarm_type: nos_devices::alarms::AlarmType::Other(identity.to_owned()),
        specific_problem: String::new(),
    }
}

/// Alarms raised by the adapters themselves (`NotificationKind::Alarm`).
struct AdapterAlarmSink {
    table: Arc<nos_devices::alarms::AlarmTable>,
}

impl AlarmSink for AdapterAlarmSink {
    fn raise_alarm(
        &self,
        device: &DeviceId,
        severity: nos_devices::alarms::AlarmSeverity,
        source_text: &str,
        _payload_json: &str,
    ) {
        let key = adapter_alarm_key(device, "nos-adapter-alarm");
        let time = nos_connect::notifications::DateTime::now();
        let outcome = if severity == nos_devices::alarms::AlarmSeverity::Erased {
            self.table.erase(&key, time, source_text).map(|_| ())
        } else {
            self.table
                .raise(nos_devices::alarms::AlarmSignal {
                    key,
                    severity,
                    text: source_text.to_owned(),
                    event_time: time,
                })
                .map(|_| ())
        };
        if outcome.is_err() {
            tracing::warn!(device = %device, "an adapter alarm was refused by the alarm table");
        }
    }
}

/// Events and state changes: only their kind is journaled (the payload may hold configuration).
type AdapterNotificationHandler = Arc<dyn Fn(&DeviceId, u64, &str, &str) + Send + Sync>;

#[derive(Default)]
struct AdapterEventSink {
    kicker_handler: Mutex<Option<AdapterNotificationHandler>>,
}

impl AdapterEventSink {
    fn set_kicker_handler(&self, handler: AdapterNotificationHandler) {
        *self
            .kicker_handler
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(handler);
    }
}

impl EventSink for AdapterEventSink {
    fn emit_event(&self, device: &DeviceId, kind: &str, payload_json: &str) {
        tracing::debug!(
            device = %device,
            kind,
            payload_bytes = payload_json.len(),
            "adapter notification"
        );
    }

    fn emit_notification(&self, device: &DeviceId, sequence: u64, kind: &str, payload_json: &str) {
        self.emit_event(device, kind, payload_json);
        let handler = self
            .kicker_handler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(handler) = handler {
            handler(device, sequence, kind, payload_json);
        }
    }
}

/// An adapter asked for a resynchronization (configuration changed, or notifications were lost):
/// the operator is told through a warning alarm until the next `sync-from`.
struct AdapterResyncSink {
    table: Arc<nos_devices::alarms::AlarmTable>,
}

impl ResyncSink for AdapterResyncSink {
    fn request_resync(&self, device: &DeviceId) {
        let signal = nos_devices::alarms::AlarmSignal {
            key: adapter_alarm_key(device, "nos-adapter-resync"),
            severity: nos_devices::alarms::AlarmSeverity::Warning,
            text: "the adapter asked for a resynchronization check; run check-sync".to_owned(),
            event_time: nos_connect::notifications::DateTime::now(),
        };
        if self.table.raise(signal).is_err() {
            tracing::warn!(device = %device, "the resynchronization alarm was refused");
        }
    }
}

impl AdaptersRuntime {
    fn open(
        config: &AdaptersConfig,
        store: Arc<Store>,
        alarms: Arc<nos_devices::alarms::AlarmTable>,
    ) -> Result<Self> {
        let catalog = AdapterCatalog::scan(&config.directory)
            .map_err(|error| anyhow::anyhow!("adapters.directory: {error}"))?;
        let event_sink = Arc::new(AdapterEventSink::default());
        let hub = NotificationHub::new(
            HubConfig::default(),
            Arc::new(AdapterAlarmSink {
                table: Arc::clone(&alarms),
            }),
            event_sink.clone(),
            Arc::new(AdapterResyncSink {
                table: Arc::clone(&alarms),
            }),
        );
        let shared = Arc::new(AdaptersShared {
            config: config.clone(),
            catalog,
            store,
            alarms,
            registry: tokio::sync::OnceCell::new(),
            hub,
            schemas: Mutex::new(BTreeMap::new()),
            streams: tokio::sync::Mutex::new(BTreeMap::new()),
            counters: Mutex::new(BTreeMap::new()),
        });
        let weak = Arc::downgrade(&shared);
        let measures: Arc<crate::observability::AdapterMeasureSource> = Arc::new(move || {
            weak.upgrade()
                .map(|shared| shared.measures())
                .unwrap_or_default()
        });
        crate::observability::register_adapter_measures(&measures);
        Ok(Self {
            shared,
            event_sink,
            _measures: measures,
        })
    }
}

impl AdaptersShared {
    fn supervisor_config(&self) -> SupervisorConfig {
        let section = &self.config;
        let defaults = nos_adapter::protocol::RpcDeadlines::default();
        let pick =
            |seconds: Option<u64>, default: Duration| seconds.map_or(default, Duration::from_secs);
        let wanted = &section.rpc_deadlines;
        SupervisorConfig {
            state_directory: section.state_directory.clone(),
            startup_timeout: Duration::from_secs(section.startup_timeout_s),
            health_interval: Duration::from_secs(section.health_interval_s),
            restart_initial: Duration::from_secs(section.restart.initial_s),
            restart_max: Duration::from_secs(section.restart.max_s),
            max_start_failures: section.restart.start_failures,
            max_message_bytes: section.max_message_bytes,
            rpc_deadlines: nos_adapter::protocol::RpcDeadlines {
                describe: pick(wanted.describe_s, defaults.describe),
                connect: pick(wanted.connect_s, defaults.connect),
                disconnect: pick(wanted.disconnect_s, defaults.disconnect),
                get_config: pick(wanted.get_config_s, defaults.get_config),
                get_state: pick(wanted.get_state_s, defaults.get_state),
                prepare: pick(wanted.prepare_s, defaults.prepare),
                commit: pick(wanted.commit_s, defaults.commit),
                abort: pick(wanted.abort_s, defaults.abort),
                revert: pick(wanted.revert_s, defaults.revert),
                fingerprint: pick(wanted.fingerprint_s, defaults.fingerprint),
                action: pick(wanted.action_s, defaults.action),
                notifications_open: pick(wanted.notifications_open_s, defaults.notifications_open),
                ping: pick(wanted.ping_s, defaults.ping),
            },
            ..SupervisorConfig::default()
        }
    }

    /// The registry, with its supervisor, created on first use.
    async fn registry(&self) -> Result<Arc<AdapterRegistry>, AdapterError> {
        self.registry
            .get_or_try_init(|| async {
                let config = self.supervisor_config();
                std::fs::create_dir_all(&config.state_directory).map_err(|error| {
                    AdapterError::Io {
                        path: config.state_directory.clone(),
                        message: error.to_string(),
                    }
                })?;
                let supervisor = AdapterSupervisor::start(self.catalog.clone(), config).await?;
                Ok(Arc::new(AdapterRegistry::new(
                    Arc::new(supervisor),
                    Arc::clone(&self.store),
                )))
            })
            .await
            .map(Arc::clone)
    }

    /// The YANG context of a package: all the modules of its `yang/` directory.
    fn schema_of(&self, package: &str) -> Result<Arc<YangContext>, String> {
        let mut cache = self.schemas.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(schema) = cache.get(package) {
            return Ok(Arc::clone(schema));
        }
        let found = self
            .catalog
            .get(package)
            .ok_or_else(|| format!("unknown adapter package {package}"))?;
        let mut builder = ContextBuilder::new();
        for file in &found.yang_modules {
            let text = std::fs::read_to_string(file).map_err(|error| {
                format!(
                    "adapter package {package}: cannot read a model ({})",
                    error.kind()
                )
            })?;
            builder = builder
                .add_module_text(&text, nos_yang::context::FormatSource::Yang)
                .map_err(|error| format!("adapter package {package}: invalid model: {error}"))?;
        }
        let schema = Arc::new(
            builder
                .compile()
                .map_err(|error| format!("adapter package {package}: invalid models: {error}"))?,
        );
        cache.insert(package.to_owned(), Arc::clone(&schema));
        Ok(schema)
    }

    /// Counters for the metrics; the totals never go back.
    fn measures(&self) -> Vec<crate::observability::AdapterMeasure> {
        let status = self
            .registry
            .get()
            .map(|registry| registry.status())
            .unwrap_or_default();
        let hub = self.hub.status();
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        self.catalog
            .names()
            .into_iter()
            .map(|name| {
                let current = status
                    .iter()
                    .find(|report| report.name == name)
                    .map_or(0, |report| u64::from(report.restarts));
                let live_dropped = hub
                    .streams
                    .iter()
                    .find(|stream| stream.adapter == name)
                    .map_or(0, |stream| stream.dropped);
                let entry = counters.entry(name.to_owned()).or_default();
                if current < entry.restarts_seen {
                    entry.restarts_base = entry.restarts_base.saturating_add(entry.restarts_seen);
                }
                entry.restarts_seen = current;
                crate::observability::AdapterMeasure {
                    adapter: name.to_owned(),
                    restarts: entry.restarts_base.saturating_add(current),
                    lost_streams: entry.lost_streams,
                    dropped_notifications: entry.dropped_closed.saturating_add(live_dropped),
                }
            })
            .collect()
    }
}

impl Server {
    /// Allows `best-effort` adapters in transactions (`adapters.allow_best_effort`).
    fn adapters_allow_best_effort(&self) -> bool {
        self.adapters
            .as_ref()
            .is_some_and(|runtime| runtime.shared.config.allow_best_effort)
    }

    /// The adapter section and package a profile needs, or the reason the device is refused.
    fn adapters_for(
        &self,
        device: &DeviceId,
        profile: &str,
        settings: &ProfileAdapterSettings,
    ) -> Result<&Arc<AdaptersShared>, Box<DeviceError>> {
        let refuse = |reason: String| {
            Box::new(DeviceError::IncompatibleProfile {
                device: device.clone(),
                reason,
            })
        };
        let package = &settings.package;
        let Some(runtime) = &self.adapters else {
            return Err(refuse(format!(
                "profile {profile} uses the adapter package {package}, but the configuration has no `adapters` section"
            )));
        };
        let Some(found) = runtime.shared.catalog.get(package) else {
            return Err(refuse(format!(
                "profile {profile} uses the unknown adapter package {package}"
            )));
        };
        nos_adapter::package::validate_settings(
            package,
            &found.manifest.settings_schema,
            &settings.settings,
        )
        .map_err(|error| refuse(error.to_string()))?;
        Ok(&runtime.shared)
    }

    /// Refuses a device whose profile was rejected at load time or needs an adapter package the
    /// server does not have.
    fn check_adapter_profile(
        &self,
        device: &DeviceId,
        profile: &str,
    ) -> Result<(), Box<DeviceError>> {
        let settings = {
            let profiles_guard = self.profiles.read().unwrap_or_else(PoisonError::into_inner);
            let Some(found) = profiles_guard.obtain(profile) else {
                if let Some(reason) = self
                    .rejected_profiles
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(profile)
                {
                    return Err(Box::new(DeviceError::IncompatibleProfile {
                        device: device.clone(),
                        reason: format!("profile '{profile}' cannot be used: {reason}"),
                    }));
                }
                return Ok(());
            };
            adapter_settings(found).map(std::borrow::Cow::into_owned)
        };
        if let Some(settings) = settings {
            self.adapters_for(device, profile, &settings)?;
        }
        Ok(())
    }

    /// The adapter side of a device, or `None` for a device of another transport. No network.
    fn adapter_of(
        &self,
        eq: &Device,
        profile: &DeviceProfile,
    ) -> Result<Option<AdapterDevice>, Box<DeviceError>> {
        let Some(settings) = adapter_settings(profile) else {
            return Ok(None);
        };
        let shared = Arc::clone(self.adapters_for(&eq.id, &profile.name, &settings)?);
        let schema = shared.schema_of(&settings.package).map_err(|reason| {
            Box::new(DeviceError::IncompatibleProfile {
                device: eq.id.clone(),
                reason,
            })
        })?;
        let mut username_var = None;
        let mut secret_vars = BTreeMap::new();
        for (name, variable) in &settings.credential_refs {
            if matches!(name.as_str(), "user" | "username") {
                username_var = Some(variable.clone());
            } else {
                secret_vars.insert(name.clone(), variable.clone());
            }
        }
        let mut digits = None;
        if matches!(settings, Cow::Owned(_)) {
            // A gNMI profile carries no credential reference: the inventory entry of the device does.
            match &eq.identifiers {
                nos_devices::inventory::CredentialsSource::Environment { user, password } => {
                    username_var = Some(user.clone());
                    secret_vars.insert("password".to_owned(), password.clone());
                }
                nos_devices::inventory::CredentialsSource::Digits(encrypted) => {
                    username_var = Some(GNMI_DIGITS_USER_KEY.to_owned());
                    secret_vars.insert("password".to_owned(), GNMI_DIGITS_PASS_KEY.to_owned());
                    digits = Some(encrypted.clone());
                }
                nos_devices::inventory::CredentialsSource::Authgroup(name) => {
                    return Err(Box::new(DeviceError::IncompatibleProfile {
                        device: eq.id.clone(),
                        reason: format!(
                            "gNMI adapter credentials do not use SSH authgroup '{name}'"
                        ),
                    }));
                }
            }
        }
        Ok(Some(AdapterDevice {
            shared,
            package: settings.package.clone(),
            target: ConnectionTarget {
                device: eq.id.to_string(),
                address: eq.host.clone(),
                port: settings.port.unwrap_or(eq.port),
                settings_json: settings.settings.to_string(),
                host_fingerprint: host_fingerprint_of(eq),
            },
            refs: CredentialRefs::new(username_var, secret_vars),
            digits,
            schema,
        }))
    }

    /// The devices of the inventory that run through `package`.
    fn adapter_device_ids(&self, package: &str) -> BTreeSet<DeviceId> {
        let devices = match Inventory::on(&self.store).list_entries() {
            Ok(devices) => devices,
            Err(error) => {
                tracing::warn!(error = %error, "cannot list the devices of an adapter package");
                return BTreeSet::new();
            }
        };
        let profiles_guard = self.profiles.read().unwrap_or_else(PoisonError::into_inner);
        devices
            .into_iter()
            .filter(|device| {
                profiles_guard
                    .obtain(&device.profile)
                    .and_then(adapter_settings)
                    .is_some_and(|settings| settings.package == package)
            })
            .map(|device| device.id)
            .collect()
    }

    /// Alarm `connection-failure` for a device the adapter cannot reach, cleared on success.
    fn adapter_connection_alarm(&self, shared: &AdaptersShared, id: &DeviceId, lost: Option<&str>) {
        let key =
            nos_devices::alarms::device_key(id, nos_devices::alarms::AlarmType::LostConnection);
        let time = nos_connect::notifications::DateTime::now();
        let outcome = match lost {
            Some(text) => shared
                .alarms
                .raise(nos_devices::alarms::AlarmSignal {
                    key,
                    severity: nos_devices::alarms::AlarmSeverity::Major,
                    text: text.to_owned(),
                    event_time: time,
                })
                .map(|_| ()),
            None => shared
                .alarms
                .erase(&key, time, "the adapter answers again")
                .map(|_| ()),
        };
        if outcome.is_err() {
            tracing::warn!(device = %id, "the connection alarm was refused by the alarm table");
        }
    }

    /// Turns a failed adapter call into the operator error, raising the connection alarm when
    /// the adapter could not be reached.
    fn adapter_failed(
        &self,
        adapter: &AdapterDevice,
        id: &DeviceId,
        error: AdapterError,
    ) -> NorthError {
        if adapter_connection_lost(&error) {
            self.adapter_connection_alarm(&adapter.shared, id, Some(&error.to_string()));
        }
        adapter_north_error(id, &error)
    }

    fn decrypt_adapter_credentials(
        &self,
        id: &DeviceId,
        digits: &nos_devices::identifiers::EncryptedCredentials,
    ) -> Result<nos_adapter::credentials::Credentials, NorthError> {
        let key = self.effective_master_key()?.ok_or_else(|| {
            NorthError::Device(Box::new(DeviceError::AbsentCredentials {
                device: id.clone(),
                variable: nos_devices::identifiers::MASTER_KEY_VARIABLE.to_owned(),
            }))
        })?;
        let plain = nos_devices::identifiers::decrypt(digits, &key, id)
            .map_err(|error| NorthError::Device(Box::new(error)))?;
        let mut creds = nos_adapter::credentials::Credentials::with_username(plain.user());
        creds.insert_secret("password", plain.password().as_bytes().to_vec());
        Ok(creds)
    }

    /// The connected backend of a device (the adapter process is started on first use).
    async fn adapter_backend(
        &self,
        adapter: &AdapterDevice,
        id: &DeviceId,
    ) -> Result<Arc<dyn AdapterBackend>, NorthError> {
        if let Some(digits) = &adapter.digits {
            let creds = self.decrypt_adapter_credentials(id, digits)?;
            let connected = async {
                let registry = adapter.shared.registry().await?;
                let backend = registry.backend_for(&adapter.package).await?;
                backend.connect(&adapter.target, &creds).await?;
                Ok(backend)
            };
            return match connected.await {
                Ok(backend) => {
                    self.adapter_connection_alarm(&adapter.shared, id, None);
                    self.attach_adapter_stream(adapter, &backend).await;
                    Ok(backend)
                }
                Err(error) => Err(self.adapter_failed(adapter, id, error)),
            };
        }
        let connected = async {
            let registry = adapter.shared.registry().await?;
            registry
                .connected_backend(&adapter.package, id, &adapter.target, &adapter.refs)
                .await
        };
        match connected.await {
            Ok(backend) => {
                self.adapter_connection_alarm(&adapter.shared, id, None);
                self.attach_adapter_stream(adapter, &backend).await;
                Ok(backend)
            }
            Err(error) => Err(self.adapter_failed(adapter, id, error)),
        }
    }

    /// Opens (or reopens, after an adapter restart or a new device) the notification stream.
    async fn attach_adapter_stream(
        &self,
        adapter: &AdapterDevice,
        backend: &Arc<dyn AdapterBackend>,
    ) {
        let shared = &adapter.shared;
        let identity = Arc::as_ptr(backend).cast::<()>() as usize;
        let devices = self.adapter_device_ids(&adapter.package);
        let mut streams = shared.streams.lock().await;
        let replaced = match streams.get(&adapter.package) {
            Some(known) if known.backend == identity && known.devices == devices => return,
            Some(known) => Some(known.backend != identity),
            None => None,
        };
        let notifies = match backend.describe().await {
            Ok(capabilities) => capabilities.notifications,
            Err(error) => {
                tracing::warn!(adapter = %adapter.package, %error, "cannot read the adapter capabilities");
                return;
            }
        };
        streams.insert(
            adapter.package.clone(),
            AttachedStream {
                backend: identity,
                devices: devices.clone(),
            },
        );
        if !notifies {
            return;
        }
        {
            let status = shared.hub.status();
            let mut counters = shared
                .counters
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = counters.entry(adapter.package.clone()).or_default();
            if let Some(stream) = status
                .streams
                .iter()
                .find(|stream| stream.adapter == adapter.package)
            {
                entry.dropped_closed = entry.dropped_closed.saturating_add(stream.dropped);
            }
            if replaced == Some(true) {
                entry.lost_streams = entry.lost_streams.saturating_add(1);
            }
        }
        if let Err(error) = shared
            .hub
            .attach(
                &adapter.package,
                Arc::clone(backend),
                devices.into_iter().collect(),
                Arc::clone(&adapter.schema),
            )
            .await
        {
            tracing::warn!(adapter = %adapter.package, %error, "cannot open the notification stream");
        }
    }

    /// `sync-from` of an adapter device: the adapter is asked for its configuration and
    /// fingerprint, both are stored in one commit.
    async fn sync_from_adapter(
        &self,
        eq: &Device,
        adapter: AdapterDevice,
        author: &str,
    ) -> Result<SyncReport, NorthError> {
        let started = std::time::Instant::now();
        let backend = self.adapter_backend(&adapter, &eq.id).await?;
        let storage = |e| NorthError::Storage(Box::new(e));
        let before = self
            .store
            .read_config(&eq.id, &adapter.schema)
            .map_err(storage)?
            .map(|stored| stored.tree);
        let report = nos_adapter::sync::sync_from(
            &*backend,
            &eq.id,
            &adapter.schema,
            &self.store,
            author,
            now(),
            false,
        )
        .await
        .map_err(|error| self.adapter_failed(&adapter, &eq.id, error))?;
        let after = self
            .store
            .read_config(&eq.id, &adapter.schema)
            .map_err(storage)?
            .map(|stored| stored.tree)
            .unwrap_or_else(|| DataTree::new(Arc::clone(&adapter.schema)));
        let kept = before.unwrap_or_else(|| DataTree::new(Arc::clone(&adapter.schema)));
        let changes = nos_data::diff::diff(&kept, &after)
            .map_err(|e| NorthError::Data(Box::new(e)))?
            .summary();
        tracing::info!(
            device = %eq.id,
            version = ?report.version,
            size = after.size(),
            duration_ms = started.elapsed().as_millis() as u64,
            "sync-from finished (adapter)"
        );
        match nos_txn::tracked::close_transactions_unfinished(
            &self.store,
            &eq.id,
            author,
            now(),
            &format!("sync-from {}", eq.id),
        ) {
            Ok(closed) => {
                if !closed.is_empty() {
                    self.lock_schemas()
                        .recent_closures
                        .insert(eq.id.clone(), closed);
                }
            }
            Err(error) => {
                tracing::error!(device = %eq.id, error = %error, "cannot close the unfinished transactions after sync-from");
            }
        }
        Ok(SyncReport {
            version: report.version,
            unchanged: report.unchanged,
            changes,
            size: after.size(),
            duration: started.elapsed(),
            capabilities: Vec::new(),
        })
    }

    /// Drift of an adapter device: the stored copy against the configuration the adapter reports.
    /// A device that was never synchronized is not contacted.
    async fn verify_adapter_drifts(
        &self,
        eq: &Device,
        adapter: AdapterDevice,
    ) -> Result<DriftReport, NorthError> {
        let stored = self
            .store
            .read_config(&eq.id, &adapter.schema)
            .map_err(|e| NorthError::Storage(Box::new(e)))?;
        if stored.is_none() {
            return Ok(DriftReport {
                state: nos_devices::drifts::SyncState::NeverSynced,
                difference: nos_data::diff::Difference::empty(Arc::clone(&adapter.schema)),
                version_reference: None,
            });
        }
        let backend = self.adapter_backend(&adapter, &eq.id).await?;
        nos_adapter::sync::compare_config(&*backend, &eq.id, &adapter.schema, &self.store)
            .await
            .map_err(|error| self.adapter_failed(&adapter, &eq.id, error))
    }

    /// Text added to `check-sync` when an adapter device is out of sync: the fingerprint the
    /// device reports and the one stored by the last `sync-from` or transaction.
    async fn adapter_drift_detail(&self, id: &DeviceId) -> Option<String> {
        let (eq, ref profile) = self.device_and_profile(id).ok()?;
        let adapter = self.adapter_of(&eq, profile).ok()??;
        let backend = self.adapter_backend(&adapter, id).await.ok()?;
        let report = nos_adapter::sync::check_sync(
            &*backend,
            id,
            &adapter.schema,
            &self.store,
            false,
            false,
        )
        .await
        .ok()?;
        match (
            report.status,
            report.received_signature,
            report.expected_signature,
        ) {
            (nos_adapter::sync::CheckSyncStatus::OutOfSync, Some(received), Some(expected)) => {
                Some(format!(
                    "fingerprint received {received}, expected {expected}"
                ))
            }
            _ => None,
        }
    }

    /// Builds the participants of the adapter devices of a transaction. The registry returned is
    /// handed to `nos-txn`; `None` when no device of the transaction uses an adapter (the
    /// transaction then follows exactly the NETCONF path).
    async fn adapter_participants(
        &self,
        ids: &[DeviceId],
    ) -> Result<Option<Arc<dyn nos_txn::participant::ParticipantRegistry>>, NorthError> {
        let mut view = None;
        let mut direct: BTreeMap<DeviceId, Arc<dyn nos_txn::participant::ExternalParticipant>> =
            BTreeMap::new();
        for id in ids {
            let (eq, ref profile) = self.device_and_profile(id).map_err(NorthError::Device)?;
            let Some(adapter) = self.adapter_of(&eq, profile).map_err(NorthError::Device)? else {
                continue;
            };
            if let Some(digits) = &adapter.digits {
                let backend = self.adapter_backend(&adapter, id).await?;
                let capabilities = backend
                    .describe()
                    .await
                    .map_err(|error| self.adapter_failed(&adapter, id, error))?;
                let digits_copy = digits.clone();
                let dev_copy = id.clone();
                let lookup: nos_adapter::participant::EnvLookup = Arc::new(move |name: &str| {
                    let key = MasterKey::from_environment().ok()?;
                    let plain =
                        nos_devices::identifiers::decrypt(&digits_copy, &key, &dev_copy).ok()?;
                    match name {
                        GNMI_DIGITS_USER_KEY => Some(plain.user().to_owned()),
                        GNMI_DIGITS_PASS_KEY => Some(plain.password().to_owned()),
                        other => std::env::var(other).ok(),
                    }
                });
                let inner = Arc::new(nos_adapter::participant::AdapterParticipant::new(
                    Arc::clone(&backend),
                    id.clone(),
                    adapter.target.clone(),
                    capabilities,
                    Arc::clone(&adapter.schema),
                    adapter.refs.clone(),
                    lookup,
                ));
                let participant: Arc<dyn nos_txn::participant::ExternalParticipant> =
                    Arc::new(DigitsStoredParticipant {
                        inner,
                        backend,
                        schema: Arc::clone(&adapter.schema),
                        store: Arc::clone(&self.store),
                        device: id.clone(),
                    });
                direct.insert(id.clone(), participant);
                continue;
            }
            let registry = match adapter.shared.registry().await {
                Ok(registry) => registry,
                Err(error) => return Err(self.adapter_failed(&adapter, id, error)),
            };
            match registry
                .participant_for_device(
                    &adapter.package,
                    id.clone(),
                    adapter.target.clone(),
                    Arc::clone(&adapter.schema),
                    adapter.refs.clone(),
                )
                .await
            {
                Ok(_) => {
                    self.adapter_connection_alarm(&adapter.shared, id, None);
                    view = Some(registry.txn_registry());
                }
                Err(error) => return Err(self.adapter_failed(&adapter, id, error)),
            }
        }
        if direct.is_empty() {
            Ok(view)
        } else {
            Ok(Some(Arc::new(CombinedParticipantRegistry {
                base: view,
                direct,
            })))
        }
    }

    /// Stops every adapter process now and waits until they are gone. Dropping the server does
    /// the same without waiting.
    pub async fn shutdown_adapters(&self) {
        let Some(runtime) = &self.adapters else {
            return;
        };
        let shared = &runtime.shared;
        let attached: Vec<String> = shared.streams.lock().await.keys().cloned().collect();
        for package in attached {
            shared.hub.detach(&package).await;
        }
        shared.streams.lock().await.clear();
        if let Some(registry) = shared.registry.get() {
            registry.stop_all().await;
        }
    }
}

/// Unix timestamp in milliseconds for store writes.
///
/// Input: none (reads the system clock).
/// Output: [`Timestamp`] in milliseconds since the Unix epoch.
///
/// ```
/// use nos_server::assembly::now;
///
/// assert!(now().0 > 0);
/// ```
pub fn now() -> Timestamp {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    Timestamp(millis)
}

struct CachedReadSchema {
    packages: Vec<crate::server_schema::PackageYang>,
    ned_identities: Vec<nos_compat::meta_package::NedIdentity>,
    schema: Arc<YangContext>,
}

struct ServerReadProvider {
    store: Arc<Store>,
    server: Option<std::sync::Weak<Server>>,
    schemas_services: Arc<SchemaServices>,
    loader: Arc<nos_compat::loader::Loader>,
    cached_schema: Mutex<Option<CachedReadSchema>>,
}

impl ServerReadProvider {
    fn build_snapshot(
        &self,
    ) -> Result<
        Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>,
        nos_compat::errors::CompatError,
    > {
        let (tree, configs) = self.build_snapshot_parts()?;
        let overlay = resource_manager::load_resource_overlay_from_store(&self.store)
            .ok()
            .map(|ov| Arc::new(Mutex::new(ov)));
        Ok(
            nos_services::servicepoint::create_read_only_sandbox_with_resources(
                tree,
                configs,
                Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
                overlay,
            ),
        )
    }

    fn build_snapshot_parts(
        &self,
    ) -> Result<(DataTree, DevicesState), nos_compat::errors::CompatError> {
        let (packages, ned_identities, ned_schemas) = if let Some(set) = self.loader.set() {
            let packages: Vec<crate::server_schema::PackageYang> = set
                .packages
                .iter()
                .filter(|loaded| loaded.state.status == nos_compat::loader::PackageStatus::Active)
                .filter(|loaded| {
                    !loaded.meta.as_ref().is_some_and(|meta| {
                        meta.components.iter().any(|component| {
                            matches!(
                                component.kind,
                                nos_compat::meta_package::ComponentKind::Ned(_)
                            )
                        })
                    })
                })
                .filter_map(|loaded| {
                    loaded
                        .package
                        .as_ref()
                        .map(|package| crate::server_schema::PackageYang {
                            package: loaded.state.name.clone(),
                            files: package.yang_models().to_vec(),
                        })
                })
                .collect();
            let ned_identities: Vec<nos_compat::meta_package::NedIdentity> =
                set.ned_schemas.keys().cloned().collect();
            (packages, ned_identities, set.ned_schemas.clone())
        } else {
            (Vec::new(), Vec::new(), BTreeMap::new())
        };

        let schema = {
            let mut guard = self
                .cached_schema
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.as_ref()
                && cached.packages == packages
                && cached.ned_identities == ned_identities
            {
                Arc::clone(&cached.schema)
            } else {
                let source_ncs = NcsModelSource::from_environment()
                    .ok()
                    .flatten()
                    .unwrap_or_else(NcsModelSource::embedded);
                let served = crate::server_schema::build_with_ned_identities(
                    Some(&source_ncs),
                    &packages,
                    &ned_identities,
                )
                .map_err(|e| nos_compat::errors::CompatError::BridgeProtocol {
                    vm: "maapi".to_owned(),
                    reason: format!("server schema build failed: {e}"),
                })?;
                let compiled = Arc::new(served.schema);
                *guard = Some(CachedReadSchema {
                    packages,
                    ned_identities,
                    schema: Arc::clone(&compiled),
                });
                compiled
            }
        };

        let mut tree = DataTree::new(Arc::clone(&schema));
        if let Ok(Some(bytes)) = self.store.read_annex(SERVER_CONFIG_ANNEX_KEY)
            && let Ok(text) = String::from_utf8(bytes)
            && !text.trim().is_empty()
        {
            let envelope =
                format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{text}</data>");
            if let Ok(cfg) = nos_data::codec_xml::decoder_xml(
                &schema,
                envelope.as_bytes(),
                &nos_data::codec_xml::DecodingOptions::default(),
            ) {
                let _ = merge_tree_contents(&mut tree, &cfg);
            }
        }
        if let Ok(keys) = self.store.annex_keys(DATA_ANNEX_PREFIX) {
            for key in keys {
                if let Ok(Some(bytes)) = self.store.read_annex(&key)
                    && let Ok(text) = String::from_utf8(bytes)
                    && !text.trim().is_empty()
                {
                    let envelope = format!(
                        "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{text}</data>"
                    );
                    if let Ok(svc) = nos_data::codec_xml::decoder_xml(
                        &schema,
                        envelope.as_bytes(),
                        &nos_data::codec_xml::DecodingOptions::default(),
                    ) {
                        let _ = merge_tree_contents(&mut tree, &svc);
                    }
                }
            }
        }

        let inventory = Inventory::on(&self.store);
        let entries = inventory.list_entries().unwrap_or_default();
        let loaded_namespaces: BTreeSet<String> = schema
            .modules_ref()
            .iter()
            .map(|module| module.namespace.clone())
            .collect();
        let mut lines = Vec::with_capacity(entries.len());
        let mut ned_ids = BTreeMap::<String, String>::new();
        let mut configs = DevicesState::new();
        for device in entries {
            let device_name = device.id.as_str().to_owned();
            let raw_ned_id = inventory.ned_id(&device.id).ok().flatten();
            if let Some(ned_id) = &raw_ned_id
                && let Some((namespace, _)) = ned_id.rsplit_once(':')
                && loaded_namespaces.contains(namespace)
            {
                ned_ids.insert(device_name.clone(), ned_id.clone());
            }
            let device_schema = self.schemas_services.schema(&device_name).or_else(|| {
                let ned_id = raw_ned_id.as_deref()?;
                let (ns, name) = ned_id.rsplit_once(':')?;
                ned_schemas
                    .get(&nos_compat::meta_package::NedIdentity::new(ns, name))
                    .cloned()
            });
            if let Some(dev_schema) = device_schema
                && let Ok(Some(stored)) = self.store.read_config(&device.id, &dev_schema)
            {
                configs.insert(device_name.clone(), stored.tree);
            }
            lines.push(nos_compat::ncs_models::InventoryLine {
                name: device_name,
                address: device.host,
                port: device.port,
                profile: device.profile,
            });
        }
        if schema.node("/tailf-ncs:devices/device").is_ok()
            && let Ok(projected) =
                nos_compat::ncs_models::project_inventory_with_ned_ids(&schema, &lines, &ned_ids)
        {
            let _ = merge_tree_contents(&mut tree, &projected);
            let has_authgroup = schema.node("/tailf-ncs:devices/device/authgroup").is_ok();
            let has_admin_state = schema
                .node("/tailf-ncs:devices/device/state/admin-state")
                .is_ok();
            for line in &lines {
                let base = format!("/tailf-ncs:devices/device[name='{}']", line.name);
                if has_authgroup
                    && let Ok(path) = nos_data::path::DataPath::parse(&format!("{base}/authgroup"))
                {
                    let _ = tree.define_text(&path, "default");
                }
                if has_admin_state
                    && let Ok(path) =
                        nos_data::path::DataPath::parse(&format!("{base}/state/admin-state"))
                {
                    let _ = tree.define_text(&path, "unlocked");
                }
            }
        }
        if let Some(server) = self.server.as_ref().and_then(std::sync::Weak::upgrade)
            && let Ok(operational) = server.operational_state_tree(&schema)
        {
            merge_tree_contents(&mut tree, &operational).map_err(|error| {
                nos_compat::errors::CompatError::BridgeProtocol {
                    vm: "maapi".to_owned(),
                    reason: error.to_string(),
                }
            })?;
        }
        Ok((tree, configs))
    }
}

impl nos_compat::python_bridge::ReadTransactionProvider for ServerReadProvider {
    fn open_read_transaction(
        &self,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<
            Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>,
            nos_compat::errors::CompatError,
        >,
    > {
        Box::pin(async move { self.build_snapshot() })
    }
}

static NEXT_OPERATIONAL_MAAPI_TRANSACTION: AtomicU64 = AtomicU64::new(1);

struct ServerOperationalWriteTransaction {
    access: Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>,
    buffer: nos_services::servicepoint::OperationalTransactionBuffer,
    base: Mutex<DataTree>,
    schema: Arc<YangContext>,
    server: std::sync::Weak<Server>,
    id: u64,
}

impl nos_compat::python_bridge::OperationalWriteTransaction for ServerOperationalWriteTransaction {
    fn access(&self) -> Arc<dyn nos_services::servicepoint::ServiceTransactionAccess> {
        Arc::clone(&self.access)
    }

    fn apply<'a>(
        &'a self,
    ) -> nos_services::servicepoint::FutureCallback<'a, Result<(), nos_compat::errors::CompatError>>
    {
        Box::pin(async move {
            let server = self.server.upgrade().ok_or_else(|| {
                nos_compat::errors::CompatError::BridgeProtocol {
                    vm: "maapi".to_owned(),
                    reason: "server is unavailable".to_owned(),
                }
            })?;
            let _write = server.operational_write_lock.lock().await;
            let before = self
                .base
                .lock()
                .map_err(|_| operational_transaction_error())?
                .clone();
            let after = self
                .buffer
                .snapshot()
                .map_err(|_| operational_transaction_error())?;
            let difference = nos_data::diff::diff(&before, &after)
                .map_err(|_| operational_transaction_error())?;
            if difference.is_empty() {
                return Ok(());
            }

            let published_before = server
                .operational_state_tree(&self.schema)
                .map_err(|_| operational_transaction_error())?;
            let mut published_after = published_before.clone();
            let mut overlay = server
                .operational_data
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .filter(|tree| tree.schema().fingerprint() == self.schema.fingerprint())
                .unwrap_or_else(|| DataTree::new(Arc::clone(&self.schema)));
            let mut deleted = server
                .operational_deleted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();

            for change in difference.changes() {
                match &change.kind {
                    nos_data::diff::ChangeKind::Created { content, .. } => {
                        overlay
                            .graft(&change.path, content.clone())
                            .map_err(|_| operational_transaction_error())?;
                        published_after
                            .graft(&change.path, content.clone())
                            .map_err(|_| operational_transaction_error())?;
                        deleted.retain(|path| !path.is_prefix_of(&change.path));
                    }
                    nos_data::diff::ChangeKind::Deleted { .. } => {
                        if overlay.obtain(&change.path).is_some() {
                            overlay
                                .delete(&change.path)
                                .map_err(|_| operational_transaction_error())?;
                        }
                        if published_after.obtain(&change.path).is_some() {
                            published_after
                                .delete(&change.path)
                                .map_err(|_| operational_transaction_error())?;
                        }
                        if !deleted.contains(&change.path) {
                            deleted.push(change.path.clone());
                        }
                    }
                    nos_data::diff::ChangeKind::ModifiedValue { after, .. } => {
                        let value = after.canonical_form();
                        overlay
                            .define_text(&change.path, &value)
                            .map_err(|_| operational_transaction_error())?;
                        published_after
                            .define_text(&change.path, &value)
                            .map_err(|_| operational_transaction_error())?;
                        deleted.retain(|path| !path.is_prefix_of(&change.path));
                    }
                    nos_data::diff::ChangeKind::Moved { .. } => {
                        return Err(operational_transaction_error());
                    }
                }
            }

            *server
                .operational_data
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(overlay);
            *server
                .operational_deleted
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = deleted;
            if let Ok(current) = server.operational_state_tree(&self.schema) {
                published_after = current;
            }
            server.publish_operational_changes(
                &published_before,
                &published_after,
                format!("python-oper-{}", self.id),
            );
            *self
                .base
                .lock()
                .map_err(|_| operational_transaction_error())? = after;
            Ok(())
        })
    }
}

fn operational_transaction_error() -> nos_compat::errors::CompatError {
    nos_compat::errors::CompatError::BridgeProtocol {
        vm: "maapi".to_owned(),
        reason: "operational transaction could not be applied".to_owned(),
    }
}

impl nos_compat::python_bridge::OperationalWriteProvider for ServerReadProvider {
    fn open_operational_write_transaction(
        &self,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<
            Arc<dyn nos_compat::python_bridge::OperationalWriteTransaction>,
            nos_compat::errors::CompatError,
        >,
    > {
        Box::pin(async move {
            let (tree, configs) = self.build_snapshot_parts()?;
            let (access, buffer) = nos_services::servicepoint::create_operational_sandbox(
                tree.clone(),
                configs,
                Arc::clone(&self.schemas_services) as Arc<dyn FournisseurSchemasService>,
            );
            let schema = Arc::clone(tree.schema());
            Ok(Arc::new(ServerOperationalWriteTransaction {
                access,
                buffer,
                base: Mutex::new(tree),
                schema,
                server: self.server.clone().unwrap_or_default(),
                id: NEXT_OPERATIONAL_MAAPI_TRANSACTION.fetch_add(1, Ordering::Relaxed),
            })
                as Arc<
                    dyn nos_compat::python_bridge::OperationalWriteTransaction,
                >)
        })
    }
}

impl Server {
    /// Recompiles already-loaded package service schemas so they include all currently loaded
    /// NED identities (required when `load_package_services` ran before `attach_j6`).
    fn refresh_service_schemas_with_ned_identities(&self) {
        let ned_identities = self.ned_identities();
        if ned_identities.is_empty() {
            return;
        }
        let source_ncs = NcsModelSource::from_environment().ok().flatten();
        let entries: Vec<(String, Vec<PathBuf>)> = self
            .schemas_services
            .package_yang_paths
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (pkg, files) in entries {
            if files.is_empty() {
                continue;
            }
            if let Ok(rebuilt) =
                compile_package_schema_with_neds(source_ncs.as_ref(), &files, &ned_identities)
            {
                self.schemas_services
                    .by_package
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(pkg, rebuilt);
            }
        }
    }

    /// Opens a read-only [`nos_services::servicepoint::ServiceTransactionAccess`] snapshot of the
    /// server tree, projected `/tailf-ncs:devices` inventory (with `ned-id`), and synced device
    /// configurations. Useful for action/validation callbacks and MAAPI read sessions.
    pub fn read_transaction_access(
        &self,
    ) -> Result<Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>, NorthError> {
        let loader = self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| {
                Arc::new(nos_compat::loader::Loader::new(
                    nos_compat::loader::ConfigLoader::default(),
                ))
            });
        let provider = ServerReadProvider {
            store: Arc::clone(&self.store),
            server: None,
            schemas_services: Arc::clone(&self.schemas_services),
            loader,
            cached_schema: Mutex::new(None),
        };
        provider.build_snapshot().map_err(|e| NorthError::Usage {
            message: e.to_string(),
        })
    }

    /// Attaches the J6 loader and its Python supervisor to this server.
    pub fn attach_j6(
        self: &Arc<Self>,
        loader: Arc<nos_compat::loader::Loader>,
        bridge: Arc<nos_compat::python_bridge::PythonBridge>,
    ) {
        let provider = Arc::new(ServerReadProvider {
            store: Arc::clone(&self.store),
            server: Some(Arc::downgrade(self)),
            schemas_services: Arc::clone(&self.schemas_services),
            loader: Arc::clone(&loader),
            cached_schema: Mutex::new(None),
        });
        bridge.set_read_provider(provider.clone());
        bridge.set_operational_write_provider(provider);
        *self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(loader);
        *self
            .bridge_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(bridge);
        self.refresh_service_schemas_with_ned_identities();
    }

    /// Registers the service points and schemas of the packages of `folder` (templates and YANG), as
    /// `--packages` does, so that the service engine knows the services of the J6 package paths. A
    /// package in error is logged and left out; the others are served.
    pub fn load_package_services(&self, folder: &Path) -> Result<Vec<PackageState>> {
        let configuration = Configuration {
            packages: Some(folder.to_path_buf()),
            ..Configuration::default()
        };
        let ned_identities = self.ned_identities();
        let states = load_services_with_nano_and_neds(
            &configuration,
            &self.services_registry,
            &self.nano_callbacks,
            &self.schemas_services,
            &ned_identities,
        )?;
        for state in &states {
            if let Some(error) = &state.error {
                tracing::warn!(package = %state.name, error = %error, "package services not loaded");
            }
        }
        Ok(states)
    }

    /// The YANG files of the active J6 service packages, in loading order (empty before the
    /// packages are loaded): what the served schema must hold besides the `ncs` models.
    ///
    /// NED packages are kept in isolated per-identity schemas (`ned_schemas`) and are exposed in
    /// the served schema via [`Server::ned_identities`] instead of mixing conflicting device YANGs.
    pub fn package_yang_files(&self) -> Vec<crate::server_schema::PackageYang> {
        let loader = self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(set) = loader.and_then(|loader| loader.set()) else {
            return Vec::new();
        };
        set.packages
            .iter()
            .filter(|loaded| loaded.state.status == nos_compat::loader::PackageStatus::Active)
            .filter(|loaded| {
                !loaded.meta.as_ref().is_some_and(|meta| {
                    meta.components.iter().any(|component| {
                        matches!(
                            component.kind,
                            nos_compat::meta_package::ComponentKind::Ned(_)
                        )
                    })
                })
            })
            .filter_map(|loaded| {
                loaded
                    .package
                    .as_ref()
                    .map(|package| crate::server_schema::PackageYang {
                        package: loaded.state.name.clone(),
                        files: package.yang_models().to_vec(),
                    })
            })
            .collect()
    }

    /// Loaded NETCONF NED identities in deterministic order, to expose in the served schema.
    pub fn ned_identities(&self) -> Vec<nos_compat::meta_package::NedIdentity> {
        let loader = self
            .loader_j6
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(set) = loader.and_then(|loader| loader.set()) else {
            return Vec::new();
        };
        set.ned_schemas.keys().cloned().collect()
    }

    async fn cancel_transaction_with_message(
        &self,
        id: Option<nos_txn::tracked::IdTransaction>,
        persist_id: Option<&str>,
        message: &str,
        author: &str,
    ) -> Result<ConfirmationReport, NorthError> {
        let connector = NetconfConnector::new();
        let clock = SystemClock;
        let mut ctx = TransactionContext::new(&self.store, &connector, &self.locks, self, &clock)
            .with_audit(&self.audit_log)
            .with_settings(self.settings.clone());
        let key = self.effective_master_key()?;
        if let Some(key) = key.as_deref() {
            ctx = ctx.with_master_key(key);
        }
        let identifier = self
            .transaction_states()
            .await?
            .into_iter()
            .find(|state| {
                id.is_some_and(|id| state.brand.id == id)
                    || persist_id.is_some_and(|token| state.brand.token == token)
            })
            .map(|state| state.brand.id);
        let message_text = identifier.map(|id| format!("{message} [transaction {id}]"));
        let mut options = OptionsConfirmation::new_items(author);
        options.persist_id = persist_id.map(str::to_owned);
        options.message = message_text;
        nos_txn::confirmed::cancel(&ctx, id, &options)
            .await
            .map_err(|e| NorthError::Transaction(Box::new(e)))
    }
}

/// Checks that the first part of a control request belongs to the allowed J8 families.
pub fn family_control_permitted(arguments: &[String]) -> bool {
    matches!(
        arguments.first().map(String::as_str),
        Some("cluster" | "update" | "queue" | "help")
    )
}

/// Refuses a write if the local Raft node is not the leader.
pub fn refuse_if_follower(node: Option<&crate::cluster::ClusterNode>) -> Result<(), NorthError> {
    let Some(node) = node else {
        return Ok(());
    };
    adapt_result_guards_cluster(node.refuse_if_follower())
}

pub(crate) fn adapt_cluster_error(error: crate::cluster::ClusterError) -> NorthError {
    match error {
        crate::cluster::ClusterError::LeaderStep { known_leader } => {
            let leader = known_leader.unwrap_or_else(|| "unknown".to_owned());
            NorthError::Protocol {
                error_type: nos_north::errors::ErrorType::Application,
                label: nos_north::errors::ErrorLabel::OperationFailed,
                path: None,
                message: format!("operation impossible, resource unavailable; leader : {leader}"),
                app_tag: Some("not-leader".to_owned()),
                info: vec![("leader".to_owned(), leader)],
            }
        }
        crate::cluster::ClusterError::Storage(error) => NorthError::Storage(Box::new(error)),
        _ => NorthError::Protocol {
            error_type: nos_north::errors::ErrorType::Application,
            label: nos_north::errors::ErrorLabel::OperationFailed,
            path: None,
            message: "operation impossible, cluster quorum unavailable".to_owned(),
            app_tag: Some("not-leader".to_owned()),
            info: Vec::new(),
        },
    }
}

fn adapt_result_guards_cluster(
    outcome: Result<(), crate::cluster::ClusterError>,
) -> Result<(), NorthError> {
    outcome.map_err(adapt_cluster_error)
}

/// Binds a control Unix socket with a private directory and rights limited to the user.
#[cfg(unix)]
pub fn open_control_socket(path: &Path) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating control folder {}", parent.display()))?;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("protecting control folder {}", parent.display()))?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)
            .with_context(|| format!("removing the old socket {}", path.display()))?,
        Ok(_) => anyhow::bail!("the control path exists and is not a socket"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspection de {}", path.display()));
        }
    }
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("creating control socket {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("protecting control socket {}", path.display()))?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_data::path::DataPath;
    use nos_yang::context::FormatSource;

    fn alarm_test_schema() -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module nos-alarmes-compat { yang-version 1.1; namespace "urn:test:alarm-state"; prefix nac;
                    identity alarm-type; identity connection-failure { base alarm-type; }
                    typedef severity { type enumeration { enum indeterminate; enum warning; enum minor; enum major; enum critical; enum cleared; } }
                    container alarms { config false; list alarm-list { key "device managed-object alarm-type specific-problem";
                    leaf device { type string; } leaf managed-object { type string; }
                    leaf alarm-type { type identityref { base alarm-type; } } leaf specific-problem { type string; }
                    leaf is-cleared { type boolean; mandatory true; } leaf last-perceived-severity { type severity; mandatory true; }
                    leaf last-status-change { type string; mandatory true; } leaf last-alarm-text { type string; }
                    list severity-history { key "received-time"; leaf received-time { type string; }
                    leaf event-time { type string; } leaf severity { type severity; } leaf alarm-text { type string; } } } } }"#,
                    FormatSource::Yang,
                )
                .expect("alarm module added")
                .add_module_text(
                    r#"module nos-kickers { yang-version 1.1; namespace "urn:nos:kickers"; prefix nk;
                    container kickers { list data-kicker { key "id"; leaf id { type string; }
                    leaf monitor { type string; } leaf trigger-expr { type string; }
                    leaf trigger-type { type string; } leaf kick-node { type string; }
                    leaf action-name { type string; } leaf priority { type int32; } } } }"#,
                    FormatSource::Yang,
                )
                .expect("kicker module added")
                .compile()
                .expect("alarm schema compiled"),
        )
    }

    fn raise_test_alarm(table: &nos_devices::alarms::AlarmTable) {
        table
            .raise(nos_devices::alarms::AlarmSignal {
                key: nos_devices::alarms::AlarmKey {
                    device: DeviceId::new("device-a").expect("device id"),
                    managed_object: nos_devices::alarms::ManagedObject::Text("device-a".to_owned()),
                    alarm_type: nos_devices::alarms::AlarmType::LostConnection,
                    specific_problem: String::new(),
                },
                severity: nos_devices::alarms::AlarmSeverity::Major,
                text: "connection lost".to_owned(),
                event_time: nos_connect::notifications::DateTime::from_nanos(10),
            })
            .expect("alarm raised");
    }

    fn device_state_test_schema() -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module tailf-ncs { yang-version 1.1; namespace "urn:test:device-state"; prefix ncs;
                    container devices { list device { key "name"; leaf name { type string; }
                    container state { config false; leaf ned-warning { type string; } } } } }"#,
                    FormatSource::Yang,
                )
                .expect("device module added")
                .add_module_text(
                    r#"module nos-kickers { yang-version 1.1; namespace "urn:nos:kickers"; prefix nk;
                    container kickers { list data-kicker { key "id"; leaf id { type string; }
                    leaf monitor { type string; } leaf trigger-expr { type string; }
                    leaf trigger-type { type string; } leaf kick-node { type string; }
                    leaf action-name { type string; } leaf priority { type int32; } } } }"#,
                    FormatSource::Yang,
                )
                .expect("kicker module added")
                .compile()
                .expect("device state schema compiled"),
        )
    }

    fn commit_queue_test_schema() -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module tailf-ncs { yang-version 1.1; namespace "urn:test:queue-state"; prefix ncs;
                    container devices { config false; container commit-queue { list queue-item { key "id";
                    leaf id { type uint64; } leaf status { type string; } } } } }"#,
                    FormatSource::Yang,
                )
                .expect("queue module added")
                .add_module_text(
                    r#"module nos-kickers { yang-version 1.1; namespace "urn:nos:kickers"; prefix nk;
                    container kickers { list data-kicker { key "id"; leaf id { type string; }
                    leaf monitor { type string; } leaf trigger-expr { type string; }
                    leaf trigger-type { type string; } leaf kick-node { type string; }
                    leaf action-name { type string; } leaf priority { type int32; } } } }"#,
                    FormatSource::Yang,
                )
                .expect("kicker module added")
                .compile()
                .expect("queue state schema compiled"),
        )
    }

    #[tokio::test]
    async fn server_config_validation_requires_mandatory_data_and_returns_a_snapshot() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module validation-test { yang-version 1.1; namespace "urn:test:validation"; prefix vt;
                    container settings { leaf mode { type string; mandatory true; } } }"#,
                    FormatSource::Yang,
                )
                .expect("validation module added")
                .compile()
                .expect("validation schema compiled"),
        );
        let server = maapi_operational_test_server();
        let core = ServerCore::new(server, Arc::clone(&schema));
        let incomplete = DataTree::new(Arc::clone(&schema));

        let error = core
            .validate_server_config_tree(&incomplete, None)
            .await
            .expect_err("mandatory server data is required");
        assert!(matches!(
            error,
            NorthError::Protocol {
                label: nos_north::errors::ErrorLabel::OperationFailed,
                path: Some(path),
                ..
            } if path == "/validation-test:settings"
        ));

        let mut complete = DataTree::new(schema);
        complete
            .define_text(
                &DataPath::parse("/validation-test:settings/mode").expect("mode path"),
                "ready",
            )
            .expect("mode configured");
        let snapshot = core
            .validate_server_config_tree(&complete, None)
            .await
            .expect("complete configuration validates");
        let snapshot = String::from_utf8(snapshot).expect("snapshot is UTF-8");
        assert!(snapshot.contains("<mode>ready</mode>"), "{snapshot}");
    }

    fn maapi_operational_test_schema() -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module test-operational-state { yang-version 1.1; namespace "urn:test:operational-state"; prefix tos;
                    container runtime { config false; leaf status { type string; } } }"#,
                    FormatSource::Yang,
                )
                .expect("operational module added")
                .add_module_text(
                    r#"module nos-kickers { yang-version 1.1; namespace "urn:nos:kickers"; prefix nk;
                    container kickers { list data-kicker { key "id"; leaf id { type string; }
                    leaf monitor { type string; } leaf trigger-expr { type string; }
                    leaf trigger-type { type string; } leaf kick-node { type string; }
                    leaf action-name { type string; } leaf priority { type int32; } } } }"#,
                    FormatSource::Yang,
                )
                .expect("kicker module added")
                .compile()
                .expect("operational schema compiled"),
        )
    }

    fn maapi_operational_test_server() -> Arc<Server> {
        static NEXT_TEST_SERVER: AtomicU64 = AtomicU64::new(1);
        let root = std::env::temp_dir().join(format!(
            "nos-operational-maapi-test-{}-{}",
            std::process::id(),
            NEXT_TEST_SERVER.fetch_add(1, Ordering::Relaxed)
        ));
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&profiles).expect("test profiles directory created");
        std::fs::write(
            profiles.join("registre.yaml"),
            "version_format: 1\nprofiles: {}\n",
        )
        .expect("test profile registry written");
        Arc::new(
            Server::open(&Configuration {
                data: root.join("data"),
                cache_schemas: root.join("cache-schemas"),
                profiles,
                ..Configuration::default()
            })
            .expect("test server opened"),
        )
    }

    async fn apply_maapi_operational_test_write(server: &Arc<Server>, schema: Arc<YangContext>) {
        let before = DataTree::new(Arc::clone(&schema));
        let (access, buffer) = nos_services::servicepoint::create_operational_sandbox(
            before.clone(),
            DevicesState::new(),
            Arc::clone(&server.schemas_services) as Arc<dyn FournisseurSchemasService>,
        );
        access
            .write("/test-operational-state:runtime/status", "ready")
            .await
            .expect("operational status written through transaction access");
        let transaction = ServerOperationalWriteTransaction {
            access,
            buffer,
            base: Mutex::new(before),
            schema,
            server: Arc::downgrade(server),
            id: 1,
        };
        nos_compat::python_bridge::OperationalWriteTransaction::apply(&transaction)
            .await
            .expect("operational MAAPI transaction applied");
    }

    #[tokio::test]
    async fn maapi_operational_write_reaches_operational_subscribers() {
        let server = maapi_operational_test_server();
        let schema = maapi_operational_test_schema();
        let before = server
            .operational_state_tree(&schema)
            .expect("initial operational state");

        apply_maapi_operational_test_write(&server, Arc::clone(&schema)).await;

        let after = server
            .operational_state_tree(&schema)
            .expect("updated operational state");
        let changes = cdb_changes_from_operational_trees(&before, &after)
            .expect("MAAPI state changes encoded");
        assert!(
            changes.iter().any(|change| {
                change.keypath == "/test-operational-state:runtime/status" && change.operation == 1
            }),
            "unexpected MAAPI changes: {changes:?}"
        );
    }

    #[tokio::test]
    async fn maapi_operational_write_fires_operational_data_kickers() {
        let server = maapi_operational_test_server();
        let schema = maapi_operational_test_schema();
        let mut kicker_config = DataTree::new(Arc::clone(&schema));
        for (path, value) in [
            (
                "/nos-kickers:kickers/data-kicker[id='runtime-ready']/id",
                "runtime-ready",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='runtime-ready']/monitor",
                "/tos:runtime/tos:status",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='runtime-ready']/trigger-expr",
                "true()",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='runtime-ready']/kick-node",
                "/tos:runtime",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='runtime-ready']/action-name",
                "runtime-ready-action",
            ),
        ] {
            let path = nos_data::path::DataPath::parse(path).expect("kicker path");
            kicker_config
                .define_text(&path, value)
                .expect("kicker field written");
        }
        let before = server
            .operational_state_tree(&schema)
            .expect("initial operational state");

        apply_maapi_operational_test_write(&server, Arc::clone(&schema)).await;

        let after = server
            .operational_state_tree(&schema)
            .expect("updated operational state");
        let invocations =
            data_kicker_invocations(&kicker_config, &before, &after, "maapi-oper-1".to_owned());
        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].1.kicker_id, "runtime-ready");
        assert_eq!(invocations[0].1.path, "/test-operational-state:runtime");
    }

    #[test]
    fn commit_queue_write_reaches_operational_subscribers() {
        let schema = commit_queue_test_schema();
        let before =
            operational_commit_queue_item_tree(&schema, 7, "waiting").expect("waiting queue item");
        let after = operational_commit_queue_item_tree(&schema, 7, "executing")
            .expect("executing queue item");

        let changes = cdb_changes_from_operational_trees(&before, &after)
            .expect("queue state changes encoded");
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].keypath,
            "/tailf-ncs:devices/commit-queue/queue-item[id='7']/status"
        );
        assert_eq!(changes[0].old_value.as_deref(), Some("waiting"));
        assert_eq!(changes[0].new_value.as_deref(), Some("executing"));
    }

    fn cdb_presence_test_schema() -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module cdb-presence-test { yang-version 1.1; namespace "urn:test:cdb-presence"; prefix cpt;
                    container runtime { config false; presence "runtime state exists"; leaf status { type string; } } }"#,
                    FormatSource::Yang,
                )
                .expect("CDB test module added")
                .compile()
                .expect("CDB test schema compiled"),
        )
    }

    fn cdb_presence_tree(schema: &Arc<YangContext>, status: &str) -> DataTree {
        let mut tree = DataTree::new(Arc::clone(schema));
        let runtime = DataPath::parse("/cdb-presence-test:runtime").expect("runtime path");
        tree.create(&runtime).expect("presence container created");
        tree.define_text(
            &runtime.join(nos_data::path::Step::simple(
                Some("cdb-presence-test"),
                "status",
            )),
            status,
        )
        .expect("runtime status written");
        tree
    }

    #[test]
    fn operational_presence_creation_notifies_subscribers_for_the_node_and_its_value() {
        let schema = cdb_presence_test_schema();
        let before = DataTree::new(Arc::clone(&schema));
        let after = cdb_presence_tree(&schema, "ready");

        let changes = cdb_changes_from_operational_trees(&before, &after)
            .expect("presence creation changes encoded");
        assert!(changes.iter().any(|change| {
            change.keypath == "/cdb-presence-test:runtime"
                && change.operation == 1
                && change.old_value.is_none()
                && change.new_value.is_none()
        }));
        assert!(changes.iter().any(|change| {
            change.keypath == "/cdb-presence-test:runtime/status"
                && change.operation == 1
                && change.old_value.is_none()
                && change.new_value.is_none()
        }));
    }

    #[test]
    fn operational_presence_deletion_notifies_subscribers_for_the_node_and_its_value() {
        let schema = cdb_presence_test_schema();
        let before = cdb_presence_tree(&schema, "ready");
        let after = DataTree::new(Arc::clone(&schema));

        let changes = cdb_changes_from_operational_trees(&before, &after)
            .expect("presence deletion changes encoded");
        assert!(changes.iter().any(|change| {
            change.keypath == "/cdb-presence-test:runtime"
                && change.operation == 2
                && change.old_value.is_none()
                && change.new_value.is_none()
        }));
        assert!(changes.iter().any(|change| {
            change.keypath == "/cdb-presence-test:runtime/status"
                && change.operation == 2
                && change.old_value.is_none()
                && change.new_value.is_none()
        }));
    }

    #[test]
    fn commit_queue_write_fires_operational_data_kickers() {
        let schema = commit_queue_test_schema();
        let mut kicker_config = DataTree::new(Arc::clone(&schema));
        for (path, value) in [
            (
                "/nos-kickers:kickers/data-kicker[id='queue-started']/id",
                "queue-started",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='queue-started']/monitor",
                "/ncs:devices/ncs:commit-queue/ncs:queue-item/ncs:status",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='queue-started']/trigger-expr",
                ". = 'executing'",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='queue-started']/kick-node",
                "/ncs:devices/ncs:commit-queue/ncs:queue-item",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='queue-started']/action-name",
                "queue-started-action",
            ),
        ] {
            let path = nos_data::path::DataPath::parse(path).expect("kicker path");
            kicker_config
                .define_text(&path, value)
                .expect("kicker field written");
        }
        let before =
            operational_commit_queue_item_tree(&schema, 7, "waiting").expect("waiting queue item");
        let after = operational_commit_queue_item_tree(&schema, 7, "executing")
            .expect("executing queue item");

        let invocations =
            data_kicker_invocations(&kicker_config, &before, &after, "queue-7".to_owned());
        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].1.kicker_id, "queue-started");
        assert_eq!(
            invocations[0].1.path,
            "/tailf-ncs:devices/commit-queue/queue-item[id='7']/status"
        );
    }

    #[test]
    fn equipment_state_write_reaches_operational_subscribers() {
        let schema = device_state_test_schema();
        let device = DeviceId::new("device-a").expect("device id");
        let before = operational_device_state_tree(&schema, &[(device.clone(), "old".to_owned())])
            .expect("initial device state");
        let after = operational_device_state_tree(&schema, &[(device, "new".to_owned())])
            .expect("updated device state");

        let changes = cdb_changes_from_operational_trees(&before, &after)
            .expect("equipment state changes encoded");
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].keypath,
            "/tailf-ncs:devices/device[name='device-a']/state/ned-warning"
        );
        assert_eq!(changes[0].old_value.as_deref(), Some("old"));
        assert_eq!(changes[0].new_value.as_deref(), Some("new"));
    }

    #[test]
    fn equipment_state_write_fires_operational_data_kickers() {
        let schema = device_state_test_schema();
        let mut kicker_config = DataTree::new(Arc::clone(&schema));
        for (path, value) in [
            (
                "/nos-kickers:kickers/data-kicker[id='device-warning']/id",
                "device-warning",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='device-warning']/monitor",
                "/ncs:devices/ncs:device/ncs:state/ncs:ned-warning",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='device-warning']/trigger-expr",
                "true()",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='device-warning']/kick-node",
                "/ncs:devices/ncs:device",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='device-warning']/action-name",
                "device-warning-action",
            ),
        ] {
            let path = nos_data::path::DataPath::parse(path).expect("kicker path");
            kicker_config
                .define_text(&path, value)
                .expect("kicker field written");
        }
        let device = DeviceId::new("device-a").expect("device id");
        let before = operational_device_state_tree(&schema, &[]).expect("empty device state");
        let after = operational_device_state_tree(&schema, &[(device, "new".to_owned())])
            .expect("updated device state");

        let invocations =
            data_kicker_invocations(&kicker_config, &before, &after, "device-1".to_owned());
        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].1.kicker_id, "device-warning");
        assert_eq!(invocations[0].1.path, "/tailf-ncs:devices");
    }

    #[test]
    fn alarm_write_reaches_operational_subscribers() {
        let schema = alarm_test_schema();
        let table = nos_devices::alarms::AlarmTable::in_memory(
            nos_devices::alarms::AlarmSettings::by_default(),
        );
        let before =
            operational_alarm_tree(&schema, &table.snapshot().expect("empty snapshot").alarms)
                .expect("empty operational tree");
        raise_test_alarm(&table);
        let after =
            operational_alarm_tree(&schema, &table.snapshot().expect("alarm snapshot").alarms)
                .expect("alarm operational tree");

        let changes =
            cdb_changes_from_operational_trees(&before, &after).expect("alarm changes encoded");
        assert!(!changes.is_empty());
        assert!(changes.iter().any(|change| {
            change.keypath == "/nos-alarmes-compat:alarms/alarm-list[device='device-a'][managed-object='device-a'][alarm-type='nos-alarmes-compat:connection-failure'][specific-problem='']/last-perceived-severity"
                && change.operation == 1
        }), "unexpected alarm changes: {changes:?}");
    }

    #[test]
    fn alarm_write_fires_operational_data_kickers() {
        let schema = alarm_test_schema();
        let mut kicker_config = DataTree::new(Arc::clone(&schema));
        for (path, value) in [
            (
                "/nos-kickers:kickers/data-kicker[id='alarm-raised']/id",
                "alarm-raised",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='alarm-raised']/monitor",
                "/nac:alarms/nac:alarm-list/nac:last-perceived-severity",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='alarm-raised']/trigger-expr",
                "true()",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='alarm-raised']/kick-node",
                "/nac:alarms/nac:alarm-list",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='alarm-raised']/action-name",
                "alarm-raised-action",
            ),
        ] {
            let path = nos_data::path::DataPath::parse(path).expect("kicker path");
            kicker_config
                .define_text(&path, value)
                .expect("kicker field written");
        }
        let table = nos_devices::alarms::AlarmTable::in_memory(
            nos_devices::alarms::AlarmSettings::by_default(),
        );
        let before =
            operational_alarm_tree(&schema, &table.snapshot().expect("empty snapshot").alarms)
                .expect("empty operational tree");
        raise_test_alarm(&table);
        let after =
            operational_alarm_tree(&schema, &table.snapshot().expect("alarm snapshot").alarms)
                .expect("alarm operational tree");

        let invocations =
            data_kicker_invocations(&kicker_config, &before, &after, "alarm-1".to_owned());
        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].1.kicker_id, "alarm-raised");
        assert_eq!(invocations[0].1.path, "/nos-alarmes-compat:alarms");
    }

    #[test]
    fn operational_service_plan_changes_are_encoded_as_cdb_notifications() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module service-state-test { yang-version 1.1; namespace "urn:test:service-state"; prefix sst;
                    container services { list service { key "name"; leaf name { type string; }
                    container plan { config false; leaf status { type string; } } } } }"#,
                    FormatSource::Yang,
                )
                .expect("module added")
                .compile()
                .expect("schema compiled"),
        );
        let mut before = DataTree::new(Arc::clone(&schema));
        before
            .define_text(
                &nos_data::path::DataPath::parse(
                    "/service-state-test:services/service[name='vpn-a']/plan/status",
                )
                .expect("plan status path"),
                "pending",
            )
            .expect("initial plan state written");
        let mut after = DataTree::new(schema);
        after
            .define_text(
                &nos_data::path::DataPath::parse(
                    "/service-state-test:services/service[name='vpn-a']/plan/status",
                )
                .expect("plan status path"),
                "ready",
            )
            .expect("updated plan state written");

        let changes = cdb_changes_from_operational_trees(&before, &after)
            .expect("operational tree diff succeeds");

        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].keypath,
            "/service-state-test:services/service[name='vpn-a']/plan/status"
        );
        assert_eq!(changes[0].operation, 4);
        assert_eq!(changes[0].old_value.as_deref(), Some("pending"));
        assert_eq!(changes[0].new_value.as_deref(), Some("ready"));
    }

    #[test]
    fn data_kicker_fires_for_a_server_written_operational_service_plan() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    r#"module nos-kickers { yang-version 1.1; namespace "urn:nos:kickers"; prefix nk;
                    container kickers { list data-kicker { key "id";
                    leaf id { type string; } leaf monitor { type string; }
                    leaf trigger-expr { type string; } leaf trigger-type { type string; }
                    leaf kick-node { type string; } leaf action-name { type string; }
                    leaf priority { type int32; } } } }"#,
                    FormatSource::Yang,
                )
                .expect("kicker module added")
                .add_module_text(
                    r#"module service-state-test { yang-version 1.1; namespace "urn:test:service-state"; prefix sst;
                    container services { list service { key "name"; leaf name { type string; }
                    container plan { config false; leaf ready { type boolean; } } } } }"#,
                    FormatSource::Yang,
                )
                .expect("service module added")
                .compile()
                .expect("schema compiled"),
        );
        let mut kicker_config = DataTree::new(Arc::clone(&schema));
        for (path, value) in [
            (
                "/nos-kickers:kickers/data-kicker[id='plan-ready']/id",
                "plan-ready",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='plan-ready']/monitor",
                "/sst:services/sst:service/sst:plan/sst:ready",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='plan-ready']/trigger-expr",
                "true()",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='plan-ready']/kick-node",
                "/sst:services/sst:service",
            ),
            (
                "/nos-kickers:kickers/data-kicker[id='plan-ready']/action-name",
                "plan-ready-action",
            ),
        ] {
            kicker_config
                .define_text(
                    &nos_data::path::DataPath::parse(path).expect("kicker path"),
                    value,
                )
                .expect("kicker field written");
        }
        let state_path = nos_data::path::DataPath::parse(
            "/service-state-test:services/service[name='vpn-a']/plan/ready",
        )
        .expect("operational service plan path");
        let before = DataTree::new(Arc::clone(&schema));
        let mut after = DataTree::new(schema);
        after
            .define_text(&state_path, "true")
            .expect("server service plan state written");

        assert_eq!(
            crate::kickers::configured_data_kickers(&kicker_config)
                .expect("configured kicker")
                .len(),
            1
        );
        let configured = crate::kickers::configured_data_kickers(&kicker_config)
            .expect("configured kicker")
            .remove(0);
        let difference = nos_data::diff::diff(&before, &after).expect("operational diff");
        assert!(
            crate::kickers::data_kicker_transition(
                &configured,
                &before,
                &after,
                difference.changes()
            )
            .expect("operational kicker transition")
            .is_some()
        );
        let invocations = data_kicker_invocations(&kicker_config, &before, &after, "t1".to_owned());

        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].1.kicker_id, "plan-ready");
        assert_eq!(invocations[0].1.path, "/service-state-test:services");
    }

    #[test]
    fn announced_modules_keep_their_namespace_when_matching_driver_roots() {
        let capabilities = vec![
            "urn:vendor:conf?module=vendor-conf&revision=2025-12-17".to_owned(),
            "urn:wrong:namespace?revision=2025-12-17&module=vendor-state".to_owned(),
        ];
        let announced = announced_module_namespaces(&capabilities);
        assert!(announced.contains(&("vendor-conf", "urn:vendor:conf")));
        assert!(announced.contains(&("vendor-state", "urn:wrong:namespace")));
        assert!(!announced.contains(&("vendor-state", "urn:vendor:state")));
    }

    #[test]
    fn device_validation_error_lists_paths_reasons_service_and_truncation() {
        use nos_data::errors::{ValidationError, ValidationKind, ValidationReport};
        use nos_data::path::DataPath;

        let range_path = DataPath::parse("/rfs:l3vpn/vrf[vrf='1']/interface/mtu")
            .unwrap_or_else(|e| panic!("range path: {e}"));
        let mandatory_path = DataPath::parse("/rfs:l3vpn/vrf[vrf='1']")
            .unwrap_or_else(|e| panic!("mandatory path: {e}"));
        let report = ValidationReport {
            errors: vec![
                ValidationError {
                    path: range_path,
                    kind: ValidationKind::InvalidValue {
                        value: "99999".to_owned(),
                        reason: "outside range 1..9216".to_owned(),
                    },
                    message: "value out of range".to_owned(),
                },
                ValidationError {
                    path: mandatory_path,
                    kind: ValidationKind::MissingMandatory {
                        name: "name".to_owned(),
                    },
                    message: "mandatory leaf 'name' missing".to_owned(),
                },
            ],
        };
        let module_prefixes = BTreeMap::from([("rfs-l3vpn".to_owned(), "rfs".to_owned())]);
        let error = device_validation_error(
            "lower",
            &report,
            &["vpn-service instance cust-1".to_owned()],
            &module_prefixes,
        );
        let NorthError::Protocol { path, message, .. } = error else {
            panic!("protocol error expected");
        };
        assert!(path.is_some_and(|value| value.contains("device[ncs:name='lower']")));
        assert!(message.contains("devices device lower config rfs:l3vpn vrf 1 interface mtu"));
        assert!(message.contains("value out of range"));
        assert!(message.contains("devices device lower config rfs:l3vpn vrf 1"));
        assert!(message.contains("mandatory leaf 'name' missing"));
        assert!(message.contains("vpn-service instance cust-1"));

        let errors = (0..VALIDATION_DISPLAY_LIMIT + 3)
            .map(|index| ValidationError {
                path: DataPath::parse(&format!("/m:root/leaf-{index}"))
                    .unwrap_or_else(|e| panic!("path: {e}")),
                kind: ValidationKind::NodeUnknown,
                message: "unknown element".to_owned(),
            })
            .collect();
        let omitted =
            device_validation_error("lower", &ValidationReport { errors }, &[], &module_prefixes);
        assert!(omitted.to_string().contains("… and 3 more"));
    }

    // requirement: NSO-TXN-COMMITQUEUE-22
    #[test]
    fn lsa_lower_failure_text_is_bounded_single_line_and_never_empty() {
        let long = "é".repeat(400);
        let text = describe_failure(&long);
        assert!(text.len() <= 256);
        assert!(text.chars().all(|c| c == 'é'));
        assert_eq!(
            describe_failure(&"first\nsecond"),
            "first second".to_owned()
        );
        assert!(!describe_failure(&"  ").is_empty());
    }

    // requirement: NSO-TXN-COMMITQUEUE-05
    #[test]
    fn lsa_lower_error_option_maps_to_the_queue_policy() {
        use nos_north::tls::LsaErrorOption;
        use nos_txn::commit_queue::ErrorOption;
        assert_eq!(
            queue_error_option(LsaErrorOption::Continue),
            ErrorOption::Continue
        );
        assert_eq!(
            queue_error_option(LsaErrorOption::Rollback),
            ErrorOption::Rollback
        );
        assert_eq!(queue_error_option(LsaErrorOption::Stop), ErrorOption::Stop);
    }

    // requirement: NSO-TXN-COMMITQUEUE-06
    #[test]
    fn lsa_lower_denial_carries_the_requested_label() {
        let outcome = lsa_denial(
            nos_north::errors::ErrorLabel::DataMissing,
            "unknown queue item",
        );
        assert!(matches!(
            outcome,
            NorthError::Protocol {
                label: nos_north::errors::ErrorLabel::DataMissing,
                ..
            }
        ));
    }

    struct NoTargets;

    impl crate::lsa_wiring::LowerTargets for NoTargets {
        fn connection(
            &self,
            _device: &DeviceId,
        ) -> Result<(nos_connect::netconf_transport::SshTarget, DeviceProfile), String> {
            Err("no credentials in this test".to_owned())
        }

        fn devices(&self) -> Result<Vec<Device>, String> {
            Ok(Vec::new())
        }
    }

    fn lsa_test_top(name: &str) -> (Arc<crate::lsa_wiring::TopWiring>, PathBuf) {
        let path =
            std::env::temp_dir().join(format!("lsa_wiring_asm_{name}_{}.yaml", std::process::id()));
        std::fs::write(
            &path,
            "lower_nodes:\n  - name: lower-1\n    cluster: lower-cluster-1\n    devices:\n      - exact: pe1\n",
        )
        .expect("write the map");
        let config = crate::config::LsaConfig {
            role: crate::config::LsaRole::Top,
            map: Some(path.clone()),
            connect_timeout_s: 1,
            request_timeout_s: 1,
            poll_interval_ms: 50,
            deep_by_default: false,
        };
        let top = crate::lsa_wiring::TopWiring::open(
            &config,
            Arc::new(NoTargets),
            Arc::new(Store::in_memory().expect("store")),
            nos_txn::lsa_queue::LsaSettings::default(),
            None,
        )
        .expect("top wiring");
        (top, path)
    }

    // requirement: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_device_commands_map_to_cross_stage_actions() {
        use crate::lsa_wiring::LowerAction;
        use nos_north::tls::DeviceRequest;
        let id = DeviceId::new("lower-1").expect("id");
        assert_eq!(
            lower_action_of(&DeviceRequest::SyncFrom(id.clone())),
            Some(LowerAction::SyncFrom)
        );
        assert_eq!(
            lower_action_of(&DeviceRequest::CheckSync(id.clone())),
            Some(LowerAction::CheckSync)
        );
        assert_eq!(
            lower_action_of(&DeviceRequest::CompareConfig(id.clone())),
            Some(LowerAction::CompareConfig)
        );
        assert_eq!(lower_action_of(&DeviceRequest::Remove(id.clone())), None);
        assert_eq!(lower_action_of(&DeviceRequest::RecoverHostKeys(id)), None);
    }

    // requirement: NSO-HA-LSA-01
    #[tokio::test]
    async fn lsa_wiring_server_without_lsa_section_has_no_top_wiring() {
        let folder = folder_test("lsa-absent");
        let configuration = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("cache"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Server::open(&configuration).expect("server");
        assert!(server.lsa_top().is_none());
        let (top, path) = lsa_test_top("attach");
        server.attach_lsa_top(top);
        assert!(server.lsa_top().is_some());
        assert!(server.detach_lsa_top().is_some());
        assert!(server.lsa_top().is_none());
        drop(server);
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: NSO-DEVICE-SYNCFROM-01
    #[test]
    fn lsa_wiring_service_targets_of_an_empty_instance_are_empty() {
        let schema = ContextBuilder::new().compile().expect("empty schema");
        let tree = DataTree::new(Arc::new(schema));
        let (top, path) = lsa_test_top("dispatch-inputs");
        assert_eq!(lsa_dispatch_inputs(&tree, &top), Vec::<DeviceId>::new());
        let _ = std::fs::remove_file(path);
    }

    // requirement: NSO-TXN-COMMITQUEUE-06
    #[tokio::test]
    async fn lsa_wiring_top_item_status_follows_the_two_stage_queue() {
        use nos_north::tls::QueueItemState;
        use nos_txn::lsa_queue::{LowerNodePlan, LsaDepositResult, LsaOptions};
        let (top, path) = lsa_test_top("status");
        // An element without lower node completes at once and is then found among the completed.
        let options = LsaOptions {
            send: nos_txn::commit_queue::Dispatch::Asynchronous,
            mode: None,
            error_option: None,
            sync_timeout: None,
            author: "alice".to_owned(),
            message: "test".to_owned(),
            comment: String::new(),
            services: Vec::new(),
        };
        let plan = LowerNodePlan {
            transaction: nos_txn::tracked::IdTransaction::new(),
            nodes: BTreeMap::new(),
        };
        let id = match top.deposit(plan, options).await.expect("deposit") {
            LsaDepositResult::Completed(element) => element.id.0,
            LsaDepositResult::AsyncSubmitted { id, .. } => id.0,
        };
        let status = lsa_top_item_status(&top, id).expect("status of the deposited item");
        assert_eq!(status.state, QueueItemState::Completed);
        assert!(status.failed_devices.is_empty());
        let unknown = lsa_top_item_status(&top, id + 1000).expect_err("unknown item");
        assert!(matches!(
            unknown,
            NorthError::Protocol {
                label: nos_north::errors::ErrorLabel::DataMissing,
                ..
            }
        ));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn adapter_target_gets_host_fingerprint_of_device() {
        let mut device = Device::new(
            "olt1",
            "192.0.2.10",
            "cli-profile",
            nos_devices::inventory::CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        )
        .expect("device");
        assert_eq!(
            host_fingerprint_of(&device).as_deref(),
            Some("SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ")
        );
        device.fingerprint_host = String::new();
        assert_eq!(host_fingerprint_of(&device), None);
    }

    #[test]
    fn assembly_write_points_guarded_by_node() {
        let outcome = adapt_result_guards_cluster(Err(crate::cluster::ClusterError::LeaderStep {
            known_leader: Some("127.0.0.1:4571".to_owned()),
        }));
        assert!(
            matches!(outcome, Err(NorthError::Protocol { ref app_tag, ref info, .. })
            if app_tag.as_deref() == Some("not-leader") && info.iter().any(|(key, value)| key == "leader" && value == "127.0.0.1:4571"))
        );
    }

    #[tokio::test]
    async fn assembly_startup_without_connection_device() {
        let folder = folder_test("demarrage-paresseux-j8");
        let configuration = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("cache"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Server::open(&configuration).expect("server initialized without connector");
        let devices = server.list_devices().await.expect("local inventory read");
        assert!(devices.is_empty());
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[tokio::test]
    async fn socket_control_permissions_0600_and_families_permitted() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!("nos-controle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let path = folder.join("controle.sock");
        let listener = open_control_socket(&path).expect("private socket opened");
        assert_eq!(
            std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&folder)
                .expect("folder")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(family_control_permitted(&[
            "cluster".to_owned(),
            "status".to_owned()
        ]));
        assert!(family_control_permitted(&["queue".to_owned()]));
        assert!(!family_control_permitted(&["transaction".to_owned()]));
        drop(listener);
        let _ = std::fs::remove_dir_all(folder);
    }
    use nos_north::commands::{ExitCode, execute, execute_j2};
    use nos_store::engine::NewCommit;
    use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
    use nos_testkit::sim_store::{Datastore, NodeXml};
    use nos_txn::plan::PlanFingerprint;
    use nos_txn::tracked::{IdTransaction, start_message};
    use std::path::PathBuf;

    const MODULE_NCS_ACTIONS: &str = r#"module ncs {
        yang-version 1.1;
        namespace "urn:ncs";
        prefix ncs;
        container devices {
            list device {
                key name;
                leaf name { type string; }
                action sync-from {
                    input { }
                    output {
                        list sync-result {
                            key device;
                            leaf device { type string; }
                            leaf result { type boolean; }
                        }
                    }
                }
            }
        }
    }"#;

    fn args_vec(slice: &[&str]) -> Vec<String> {
        slice.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn configuration_j4_activates_restconf_only_if_section_present() {
        let folder = folder_test("j4-restconf-configure");
        let with_restconf = folder.join("avec-restconf.yaml");
        let without_restconf = folder.join("sans-restconf.yaml");
        std::fs::write(
            &with_restconf,
            "version: 1\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    port: 18443\n    certificate: serveur.pem\n    key: serveur.cle\n",
        )
        .expect("RESTCONF configuration written");
        std::fs::write(&without_restconf, "version: 1\nlisteners: {}\n")
            .expect("configuration without RESTCONF written");

        let active = crate::config::load_j4(&with_restconf).expect("RESTCONF configuration loaded");
        let inactive = crate::config::load_j4(&without_restconf)
            .expect("configuration without RESTCONF loaded");

        assert!(active.restconf.is_some());
        assert!(inactive.restconf.is_none());
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn configuration_j4_preserves_restconf_own_transport() {
        let folder = folder_test("j4-restconf-transport-configure");
        let path = folder.join("serveur.yaml");
        std::fs::write(
            &path,
            "version: 1\nlisteners:\n  restconf:\n    address: 127.0.0.2\n    port: 18443\n    certificate: serveur.pem\n    key: serveur.cle\n",
        )
        .expect("RESTCONF configuration written");

        let configuration = crate::config::load_j4(&path).expect("RESTCONF configuration loaded");
        let restconf = configuration.restconf.expect("RESTCONF section present");

        assert_eq!(
            restconf.address,
            "127.0.0.2:18443".parse().expect("valid address")
        );
        assert_eq!(restconf.port, 18443);
        let _ = std::fs::remove_dir_all(folder);
    }

    fn folder_test(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("nos-wp323-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("test folder created");
        path
    }

    #[test]
    fn commit_queue_activation_combines_global_and_device_settings() {
        let schema = Arc::new(
            crate::server_schema::build(
                Some(&nos_compat::ncs_models::NcsModelSource::embedded()),
                &[],
            )
            .expect("server schema built")
            .schema,
        );
        let mut config = DataTree::new(schema);
        let global = nos_data::path::DataPath::parse(
            "/tailf-ncs:devices/tailf-ncs:global-settings/tailf-ncs:commit-queue/tailf-ncs:enabled-by-default",
        )
        .expect("global queue setting path");
        config
            .define_text(&global, "false")
            .expect("global setting");
        let one_device = nos_data::path::DataPath::parse(
            "/tailf-ncs:devices/tailf-ncs:device[name='r1']/tailf-ncs:commit-queue/tailf-ncs:enabled",
        )
        .expect("device queue setting path");
        config
            .define_text(&one_device, "true")
            .expect("device setting");

        assert!(configured_commit_queue_enabled(
            &config,
            &[DeviceId::new("r1").expect("device id")],
            true,
        ));
        assert!(!configured_commit_queue_enabled(
            &config,
            &[DeviceId::new("r2").expect("device id")],
            true,
        ));
        config
            .define_text(&global, "true")
            .expect("global enablement");
        assert!(configured_commit_queue_enabled(
            &config,
            &[DeviceId::new("r2").expect("device id")],
            false,
        ));
        config
            .define_text(&global, "false")
            .expect("global disablement");
        assert!(!configured_commit_queue_enabled(
            &config,
            &[
                DeviceId::new("r1").expect("device id"),
                DeviceId::new("r2").expect("device id"),
            ],
            false,
        ));
        let mixed = configured_commit_queue_devices(
            &config,
            &[
                DeviceId::new("r1").expect("device id"),
                DeviceId::new("r2").expect("device id"),
            ],
            false,
        );
        assert_eq!(mixed.len(), 1);
        assert!(mixed.contains(&DeviceId::new("r1").expect("device id")));
    }

    #[tokio::test]
    async fn interactive_commit_queue_read_uses_the_persistent_queue() {
        let folder = folder_test("interactive-commit-queue");
        let server = Arc::new(
            Server::open(&Configuration {
                data: folder.join("data"),
                cache_schemas: folder.join("cache"),
                profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
                packages: None,
                substitute: None,
                ..Configuration::default()
            })
            .expect("server opened"),
        );
        let schema = Arc::new(
            crate::server_schema::build(
                Some(&nos_compat::ncs_models::NcsModelSource::embedded()),
                &[],
            )
            .expect("server schema built")
            .schema,
        );
        let core = ServerCore::new(server, schema);
        let identity = nos_north::tls::Identity::new_value(
            "reader",
            nos_north::tls::Method::Password,
            "127.0.0.1".parse().expect("loopback address"),
            nos_north::tls::Listener::Cli,
        );
        let text = nos_north::tls::Core::commit_queue_operation(
            &core,
            &identity,
            nos_north::tls::CommitQueueOperation::List,
        )
        .await
        .expect("queue read succeeded");
        assert!(
            text.contains("the queue is empty"),
            "unexpected output: {text}"
        );
        drop(core);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[tokio::test]
    async fn commit_queue_operational_tree_lists_persisted_items() {
        let folder = folder_test("commit-queue-operational-tree");
        let server = Arc::new(
            Server::open(&Configuration {
                data: folder.join("data"),
                cache_schemas: folder.join("cache"),
                profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
                packages: None,
                substitute: None,
                ..Configuration::default()
            })
            .expect("server opened"),
        );
        let schema = Arc::new(
            crate::server_schema::build(
                Some(&nos_compat::ncs_models::NcsModelSource::embedded()),
                &[],
            )
            .expect("server schema built")
            .schema,
        );
        let core = ServerCore::new(server, schema);
        let queue = core.lower_queue().await.expect("queue opened");
        let id = queue
            .queue
            .add_lock(&[DeviceId::new("r1").expect("device id")], false)
            .expect("item queued");
        let identity = nos_north::tls::Identity::new_value(
            "reader",
            nos_north::tls::Method::Password,
            "127.0.0.1".parse().expect("loopback address"),
            nos_north::tls::Listener::Netconf,
        );
        let target = nos_north::tls::NorthboundTarget::Server(
            nos_data::path::DataPath::parse("/tailf-ncs:devices/tailf-ncs:commit-queue")
                .expect("commit queue path"),
        );
        let tree = nos_north::tls::Core::read_config(
            &core,
            &identity,
            nos_north::tls::Datastore::Running,
            &target,
            nos_north::tls::ReadVersion::Current,
        )
        .await
        .expect("queue data read")
        .expect("queue data exists");

        let paths = tree
            .browse()
            .map(|(path, _)| path.to_string())
            .collect::<Vec<_>>();
        assert!(
            paths
                .iter()
                .any(|path| path.ends_with("/status") && path.contains(&format!("id='{id}'"))),
            "queue status path missing for {id}: {paths:?}"
        );
        let action = nos_data::codec_json::OperationTree {
            schema: nos_north::tls::Core::schema_server(&core),
            operation: nos_data::path::DataPath::parse(&format!(
                "/tailf-ncs:devices/commit-queue/queue-item[id='{id}']/delete"
            ))
            .expect("queue delete action path"),
            direction: nos_data::codec_json::OperationDirection::Entry,
            nodes: Vec::new(),
        };
        nos_north::tls::Core::execute_operation(&core, &identity, None, action)
            .await
            .expect("northbound delete action succeeded");
        assert!(
            queue
                .queue
                .state(nos_txn::commit_queue::IdElement(id.0))
                .is_none()
        );
        drop(core);
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: BRIEF-PROD-4
    #[test]
    fn policy_rejects_community_profile_without_interrupting_load() {
        let root = folder_test("profil-communautaire");
        let folder = root.join("profil-test");
        std::fs::create_dir_all(&folder).expect("profile folder created");
        let yaml = include_str!("../../../profiles/nokia-sros/profil.yaml")
            .replace("name: nokia-sros", "name: profil-test");
        std::fs::write(folder.join("profil.yaml"), yaml).expect("profile written");

        let levels = std::collections::BTreeMap::from([(
            "profil-test".to_owned(),
            "communautaire".to_owned(),
        )]);
        let admitted = load_server_profiles_with_levels(&root, true, &levels)
            .expect("profile loaded with admission");
        let refused =
            load_server_profiles_with_levels(&root, false, &levels).expect("loading continued");

        assert!(admitted.obtain("profil-test").is_some());
        assert!(refused.obtain("profil-test").is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    // requirement: NSO-PKG-STRUCTURE-02
    #[test]
    fn accepted_substitute_example_and_denied_invalid_schema() {
        let root = folder_test("substitut");
        let valid = root.join("valide.yaml");
        std::fs::write(
            &valid,
            "version: 1\nservice_point: vpn-service\nrules: [{profile: nokia-sros, template: vpn-template, devices: \"/device\"}]\n",
        )
        .expect("valid substitute written");
        let substitute = validate_substitute(&valid).expect("valid local substitute");
        assert_eq!(substitute.version, 1);

        let unknown = root.join("inconnu.yaml");
        std::fs::write(&unknown, "version: 1\ncle_inconnue: x\n").expect("file written");
        assert!(validate_substitute(&unknown).is_err());
        let version = root.join("version.yaml");
        std::fs::write(
            &version,
            "version: 2\nservice_point: p\nrules: [{profile: p, template: t, devices: /}]\n",
        )
        .expect("file written");
        assert!(validate_substitute(&version).is_err());
        let empty = root.join("vide.yaml");
        std::fs::write(&empty, "version: 1\nservice_point: p\nrules: []\n").expect("file written");
        assert!(validate_substitute(&empty).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    // unrecognized spec reference (not an active citation): NSO-PKG-CHARGEMENT-01
    #[test]
    fn package_broken_is_discarded_without_blocking_others() {
        let root = folder_test("packages");
        for name in ["bon-a", "casse", "bon-b"] {
            let folder = root.join(name);
            std::fs::create_dir_all(&folder).expect("package created");
            let content = if name == "casse" {
                "<ncs-package>".to_owned()
            } else {
                format!("<ncs-package><name>{name}</name></ncs-package>")
            };
            std::fs::write(folder.join("package-meta-data.xml"), content)
                .expect("descriptor written");
        }
        let configuration = Configuration {
            packages: Some(root.clone()),
            substitute: None,
            ..Configuration::default()
        };
        let registry = Arc::new(ServicePointRegistry::new());
        let states = load_services(
            &configuration,
            &registry,
            &Arc::new(SchemaServices::default()),
        )
        .expect("readable package folder");
        assert_eq!(states.len(), 3);
        assert!(
            states
                .iter()
                .any(|state| state.name == "casse" && state.error.is_some())
        );
        assert!(
            states
                .iter()
                .any(|state| state.name == "bon-a" && state.error.is_none())
        );
        assert!(
            states
                .iter()
                .any(|state| state.name == "bon-b" && state.error.is_none())
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn load_schemas_templates_and_isolate_package_errors() {
        let root = folder_test("chargement-complet");
        let packages = root.join("packages");
        let xml_template = "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\" servicepoint=\"paquet-point\"><configure/></config-template>";
        for name in [
            "a-yang-ok",
            "yang-invalide",
            "template-invalide",
            "z-doublon",
        ] {
            let package = packages.join(name);
            std::fs::create_dir_all(&package).expect("package created");
            std::fs::write(
                package.join("package-meta-data.xml"),
                format!("<ncs-package><name>{name}</name></ncs-package>"),
            )
            .expect("descriptor written");
            if name == "a-yang-ok" {
                let yang = package.join("src/yang");
                std::fs::create_dir_all(&yang).expect("YANG folder created");
                std::fs::write(
                    yang.join("paquet-test.yang"),
                    r#"module paquet-test { yang-version 1.1; namespace "urn:paquet:test"; prefix pt; revision 2025-01-01; container configure { leaf name { type string; } } }"#,
                )
                .expect("YANG model written");
                let templates = package.join("templates");
                std::fs::create_dir_all(&templates).expect("templates folder created");
                std::fs::write(templates.join("service.xml"), xml_template)
                    .expect("service template written");
                std::fs::write(
                    templates.join("commun.xml"),
                    "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"><configure/></config-template>",
                )
                .expect("template without dot written");
            } else if name == "yang-invalide" {
                let yang = package.join("src/yang");
                std::fs::create_dir_all(&yang).expect("YANG folder created");
                std::fs::write(yang.join("casse.yang"), "module casse { this is not YANG")
                    .expect("invalid model written");
            } else {
                let templates = package.join("templates");
                std::fs::create_dir_all(&templates).expect("templates folder created");
                let content = if name == "z-doublon" {
                    xml_template
                } else {
                    "<config-template"
                };
                std::fs::write(templates.join("service.xml"), content).expect("template written");
            }
        }
        let substitute = root.join("substitut.yaml");
        std::fs::write(
            &substitute,
            "version: 1\nservice_point: paquet-point\nrules: [{profile: p, template: absent, devices: '/device'}]\n",
        )
        .expect("substitute written");
        let registry = Arc::new(ServicePointRegistry::new());
        let schemas = Arc::new(SchemaServices::default());
        let states = load_services(
            &Configuration {
                packages: Some(packages),
                substitute: Some(substitute),
                ..Configuration::default()
            },
            &registry,
            &schemas,
        )
        .expect("individual errors stay isolated");
        assert!(
            states
                .iter()
                .any(|state| state.name == "a-yang-ok" && state.error.is_none())
        );
        assert!(
            states
                .iter()
                .any(|state| state.name == "yang-invalide" && state.error.is_some())
        );
        assert!(
            states
                .iter()
                .any(|state| state.name == "template-invalide" && state.error.is_some())
        );
        assert!(
            states
                .iter()
                .any(|state| state.name == "z-doublon" && state.error.is_some())
        );
        assert!(
            schemas
                .by_package
                .lock()
                .expect("accessible schemas")
                .contains_key("a-yang-ok")
        );
        assert!(matches!(
            registry.obtain("paquet-point"),
            Ok(Implementation::OnlyTemplate(_))
        ));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn strict_template_loading_checks_declared_ned_conditions() {
        let root = folder_test("template-ned-metadata");
        let packages = root.join("packages");
        for (name, mode, supported) in [
            ("ned-unsupported", "strict", ""),
            (
                "ned-supported",
                "strict",
                "<supported-ned-id>id:driver</supported-ned-id>",
            ),
            ("ned-relaxed", "relaxed", ""),
        ] {
            let folder = packages.join(name);
            let templates = folder.join("templates");
            std::fs::create_dir_all(&templates).expect("package templates created");
            std::fs::write(
                folder.join("package-meta-data.xml"),
                format!(
                    r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages" xmlns:id="urn:test:ned"><name>{name}</name><package-version>1</package-version><template-loading-mode>{mode}</template-loading-mode>{supported}</ncs-package>"#
                ),
            )
            .expect("package metadata written");
            std::fs::write(
                templates.join("ned.xml"),
                format!(
                    r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:id="urn:test:ned" servicepoint="{name}-service"><?if-ned-id id:driver?><configure/><?end?></config-template>"#
                ),
            )
            .expect("service template written");
        }
        let states = load_services(
            &Configuration {
                packages: Some(packages),
                ..Configuration::default()
            },
            &Arc::new(ServicePointRegistry::new()),
            &Arc::new(SchemaServices::default()),
        )
        .expect("package loading completes with isolated errors");
        assert!(states.iter().any(|state| {
            state.name == "ned-unsupported"
                && state
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("undeclared NED condition"))
        }));
        assert!(
            states
                .iter()
                .any(|state| state.name == "ned-supported" && state.error.is_none())
        );
        assert!(
            states
                .iter()
                .any(|state| state.name == "ned-relaxed" && state.error.is_none())
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn substitute_conflict_guards_already_recorded_template() {
        let root = folder_test("substitut-conflit");
        let package = root.join("packages").join("vpn");
        std::fs::create_dir_all(package.join("templates")).expect("templates folder created");
        std::fs::write(
            package.join("package-meta-data.xml"),
            "<ncs-package><name>vpn</name></ncs-package>",
        )
        .expect("descriptor written");
        std::fs::write(
            package.join("templates/t.xml"),
            "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\" servicepoint=\"vpn-service\"><configure/></config-template>",
        )
        .expect("template written");
        let substitute = root.join("substitut.yaml");
        std::fs::write(
            &substitute,
            "version: 1\nservice_point: vpn-service\nrules: [{profile: p, template: t, devices: '/device'}]\n",
        )
        .expect("substitute written");
        let registry = Arc::new(ServicePointRegistry::new());
        let states = load_services(
            &Configuration {
                packages: Some(root.join("packages")),
                substitute: Some(substitute),
                ..Configuration::default()
            },
            &registry,
            &Arc::new(SchemaServices::default()),
        )
        .expect("the callback conflict remains a warning");
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].error, None);
        assert!(matches!(
            registry.obtain("vpn-service"),
            Ok(Implementation::OnlyTemplate(_))
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    // unrecognized spec reference (not an active citation): NSO-PKG-CHARGEMENT-01
    #[test]
    fn second_template_failure_does_not_publish_first() {
        let root = folder_test("paquet-atomique-templates");
        let package = root.join("vpn");
        std::fs::create_dir_all(package.join("templates")).expect("templates folder created");
        std::fs::write(
            package.join("package-meta-data.xml"),
            "<ncs-package><name>vpn</name></ncs-package>",
        )
        .expect("descriptor written");
        let template = "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\" servicepoint=\"vpn-service\"/>";
        std::fs::write(package.join("templates/a.xml"), template).expect("first template written");
        std::fs::write(package.join("templates/b.xml"), template).expect("second template written");
        let registry = Arc::new(ServicePointRegistry::new());
        let states = load_services(
            &Configuration {
                packages: Some(root.clone()),
                substitute: None,
                ..Configuration::default()
            },
            &registry,
            &Arc::new(SchemaServices::default()),
        )
        .expect("failure isolated at package level");
        assert!(
            states
                .iter()
                .any(|state| state.name == "vpn" && state.error.is_some())
        );
        assert!(matches!(
            registry.obtain("vpn-service"),
            Err(nos_services::errors::ServiceError::UnknownServicePoint { .. })
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn substitute_recorded_callback_only_on_its_point() {
        let root = folder_test("substitut-rappel");
        let package = root.join("packages").join("vpn");
        std::fs::create_dir_all(package.join("templates")).expect("folder created");
        std::fs::write(
            package.join("package-meta-data.xml"),
            "<ncs-package><name>vpn</name></ncs-package>",
        )
        .expect("descriptor written");
        std::fs::write(package.join("templates/t.xml"), "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"><configure/></config-template>").expect("template written");
        let substitute = root.join("substitut.yaml");
        std::fs::write(&substitute, "version: 1\nservice_point: vpn-service\nrules: [{profile: p, template: t, devices: '/device'}]\n").expect("substitute written");
        let configuration = Configuration {
            packages: Some(root.join("packages")),
            substitute: Some(substitute),
            ..Configuration::default()
        };
        let registry = Arc::new(ServicePointRegistry::new());
        let schemas = Arc::new(SchemaServices::default());
        let packages =
            load_services(&configuration, &registry, &schemas).expect("valid package folder");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].error, None);
        assert_eq!(registry.points(), vec!["vpn-service"]);
        assert!(matches!(
            registry.obtain("vpn-service"),
            Ok(Implementation::Callback(_))
        ));
        assert!(matches!(
            registry.obtain("autre"),
            Err(nos_services::errors::ServiceError::UnknownServicePoint { .. })
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn callback_substitute_signaled_device_whose_profile_has_no_rule() {
        let yang = r#"module rappel-test { yang-version 1.1; namespace "urn:rappel:test"; prefix rt;
            list service { key name; leaf name { type string; } leaf device { type string; } }
        }"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .expect("compiled schema"),
        );
        let data = nos_data::codec_xml::decoder_xml(
            &schema,
            b"<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><service xmlns=\"urn:rappel:test\"><name>x</name><device>r1</device></service></data>",
            &nos_data::codec_xml::DecodingOptions::default(),
        ).expect("decoded data");
        let instance = data.roots()[0].path();
        let provider = Arc::new(SchemaServices::default());
        provider
            .profiles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("r1".to_owned(), "autre".to_owned());
        let template = Arc::new(
            Template::parse(
                "vide",
                "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"/>",
            )
            .expect("template parsed"),
        );
        let callback = CallbackFromSubstitute {
            substitute: Substitute {
                version: 1,
                service_point: "vpn-service".to_owned(),
                rules: vec![SubstituteRule {
                    profile: "nokia".to_owned(),
                    template: "vide".to_owned(),
                    devices: "device".to_owned(),
                    variables: HashMap::new(),
                }],
            },
            templates: HashMap::from([(("fixture".to_owned(), "vide".to_owned()), template)]),
            schemas: provider,
        };
        let schema_provider: Arc<dyn FournisseurSchemasService> = callback.schemas.clone();
        let context = TemplateContext::new(&data, instance, schema_provider);
        let error = callback
            .create(&context)
            .expect_err("profile without rule refused");
        assert!(
            matches!(error, nos_services::errors::ServiceError::CallbackFailed { reason, .. } if reason.contains("r1"))
        );
        callback
            .schemas
            .profiles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("r1".to_owned(), "nokia".to_owned());
        let error = callback
            .create(&context)
            .expect_err("template with no effect reported");
        assert!(
            matches!(error, nos_services::errors::ServiceError::CallbackFailed { reason, .. } if reason.contains("no matching profile device"))
        );
    }

    async fn start_nokia_simulator(
        user: &str,
        password: &str,
    ) -> nos_testkit::sim_netconf::SimulatorHandle {
        start_nokia_simulator_with_commit(user, password, false).await
    }

    async fn start_nokia_simulator_j2(
        user: &str,
        password: &str,
    ) -> nos_testkit::sim_netconf::SimulatorHandle {
        start_nokia_simulator_with_commit(user, password, true).await
    }

    async fn start_nokia_simulator_with_commit(
        user: &str,
        password: &str,
        with_confirmed_commit: bool,
    ) -> nos_testkit::sim_netconf::SimulatorHandle {
        let name = if with_confirmed_commit {
            "sim-wp127-j2"
        } else {
            "sim-wp127"
        };
        let mut config_sim = nos_testkit::sim_sros::config_sros(name, user, password);
        if !with_confirmed_commit {
            config_sim.with_confirmed_commit = false;
            config_sim.confirmed_commit_version =
                nos_testkit::sim_netconf::ConfirmedCommitVersion::NoneEntry;
            config_sim.with_validate = false;
        }
        Simulator::start(config_sim)
            .await
            .expect("simulator started")
    }

    // requirement: RFC8040-4.2-MUST-1, BRIEF-SIG-4
    // requirement-na: RFC6241-7-SHOULD-2 This test checks the RESTCONF/NETCONF success path, not the handling of rpc-error in RPC replies.
    #[tokio::test]
    async fn assembly_j4_linked_https_netconf_history_and_metrics_same_engine() {
        let var_user = "CARGO_PKG_NAME";
        let var_password = "CARGO_MANIFEST_DIR";
        let user_device = std::env::var(var_user).expect("test variable defined");
        let secret_device = std::env::var(var_password).expect("test secret defined");
        let simulator = start_nokia_simulator_j2(&user_device, &secret_device).await;
        let simulator_port = simulator.address().port().to_string();
        let fingerprint_host = simulator.fingerprint_host_key();
        let folder = folder_test("j4-coeur-restconf-netconf");
        let configuration = Configuration {
            data: folder.join("donnees"),
            cache_schemas: folder.join("cache-schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Arc::new(Server::open(&configuration).expect("test server opened"));
        let (code, _, error) = execute_without_secret(
            &[
                "device",
                "r1",
                "add",
                "--host",
                "127.0.0.1",
                "--port",
                &simulator_port,
                "--profile",
                "nokia-sros",
                "--host-fingerprint",
                &fingerprint_host,
                "--var-user",
                var_user,
                "--var-password",
                var_password,
            ],
            &server,
            &secret_device,
        )
        .await;
        assert_eq!(code, ExitCode::Success, "{error}");
        let (code, _, error) =
            execute_without_secret(&["device", "r1", "sync-from"], &server, &secret_device).await;
        assert_eq!(code, ExitCode::Success, "{error}");

        let mut users = nos_north::users::UserBase::empty();
        users
            .create("porte-test", "mot-de-passe-test-j4-423")
            .expect("gate account created");
        let authenticator = nos_north::users::LocalAuthenticator::try_new(
            Arc::new(std::sync::RwLock::new(users)),
            Vec::new(),
            std::time::Duration::from_secs(30),
            1,
        )
        .expect("authenticator created");
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("certificate generated");
        let certificate_path = folder.join("serveur.pem");
        let key_path = folder.join("serveur.cle");
        std::fs::write(&certificate_path, certificate.cert.pem()).expect("certificate written");
        std::fs::write(&key_path, certificate.signing_key.serialize_pem()).expect("key written");
        #[cfg(unix)]
        std::fs::set_permissions(
            &key_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .expect("key permissions restricted");
        let schema_server = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    nos_testkit::sim_sros::MODULE_NOKIA_CONF_TEST,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("configuration module added")
                .add_module_text(MODULE_NCS_ACTIONS, nos_yang::context::FormatSource::Yang)
                .expect("NCS action module added")
                .add_module_text(
                    "module schema-import-fixture { yang-version 1.1; namespace \"urn:test:schema-import\"; prefix sif; import ietf-inet-types { prefix inet; } leaf address { type inet:ip-address; } }",
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module importing ietf-inet-types added")
                .compile()
                .expect("compiled server configuration schema"),
        );
        let core = Arc::new(ServerCore::with_sources(
            Arc::clone(&server),
            Arc::clone(&schema_server),
            HashMap::from([(
                ("nokia-conf".to_owned(), Some("2025-10-01".to_owned())),
                nos_testkit::sim_sros::MODULE_NOKIA_CONF_TEST.to_owned(),
            )]),
        ));
        let source_module =
            nos_north::tls::Core::source_module(&*core, "nokia-conf", Some("2025-10-01"))
                .await
                .expect("known YANG text returned");
        assert_eq!(source_module, nos_testkit::sim_sros::MODULE_NOKIA_CONF_TEST);
        let inet_types = nos_north::tls::Core::source_module(&*core, "ietf-inet-types", None)
            .await
            .expect("compiled IETF source is returned");
        assert!(
            inet_types.contains("module ietf-inet-types"),
            "{inet_types}"
        );
        let importing_module =
            nos_north::tls::Core::source_module(&*core, "schema-import-fixture", None)
                .await
                .expect("compiled package source is returned");
        assert!(
            importing_module.contains("module schema-import-fixture")
                && importing_module.contains("leaf address"),
            "{importing_module}"
        );
        let core_contract: Arc<dyn nos_north::tls::Core> = core.clone();
        let authenticator: Arc<dyn nos_north::tls::Authenticator> = Arc::new(authenticator);
        let context = Arc::new(nos_north::tls::ListenersContext::new(
            Arc::clone(&core_contract),
            authenticator,
            nos_north::tls::ListenerLimits::default(),
        ));
        let port_free = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("RESTCONF port available")
            .local_addr()
            .expect("port address available")
            .port();
        let configuration_path = folder.join("serveur-j4.yaml");
        std::fs::write(
            &configuration_path,
            format!(
                "version: 1\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    port: {port_free}\n    certificate: {}\n    key: {}\n",
                certificate_path.display(),
                key_path.display()
            ),
        )
        .expect("RESTCONF configuration written");
        let configuration_j4 =
            crate::config::load_j4(&configuration_path).expect("RESTCONF configuration loaded");
        let restconf = configuration_j4
            .restconf
            .expect("RESTCONF gate enabled by its configuration");
        let tls = nos_north::tls::ConfigTls::new_value(restconf.certificate, restconf.key);
        let https = nos_north::restconf::start_https(restconf.address, &tls, Arc::clone(&context))
            .await
            .expect("HTTPS gate started");
        assert_eq!(https.local_address(), restconf.address);
        let url = format!(
            "https://127.0.0.1:{}/restconf/data/ncs:devices/device=r1/config/nokia-conf:configure/system",
            https.local_address().port()
        );
        let body = folder.join("modification.json");
        let put_output = folder.join("sortie-put.txt");
        std::fs::write(&body, r#"{"nokia-conf:system":{"name":"valeur-j4-423"}}"#)
            .expect("body written");
        let put_response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::process::Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--insecure",
                    "--http1.1",
                    "--noproxy",
                    "*",
                    "--user",
                    "porte-test:mot-de-passe-test-j4-423",
                    "-X",
                    "PUT",
                    "-H",
                    "Content-Type: application/yang-data+json",
                    "--data-binary",
                ])
                .arg(format!("@{}", body.display()))
                .args([
                    "-o",
                    put_output.to_str().expect("UTF-8 path"),
                    "-w",
                    "%{http_code}",
                    &url,
                ])
                .output(),
        )
        .await
        .expect("bounded RESTCONF request")
        .expect("curl started");
        let status_put = String::from_utf8_lossy(&put_response.stdout)
            .trim()
            .to_owned();
        let error_body = std::fs::read_to_string(&put_output).unwrap_or_default();
        assert!(
            put_response.status.success() && ["201", "204"].contains(&status_put.as_str()),
            "PUT RESTCONF : {status_put}, {error_body}, {}",
            String::from_utf8_lossy(&put_response.stderr)
        );
        let get_response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::process::Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--insecure",
                    "--http1.1",
                    "--noproxy",
                    "*",
                    "--user",
                    "porte-test:mot-de-passe-test-j4-423",
                    &url,
                ])
                .output(),
        )
        .await
        .expect("bounded RESTCONF read")
        .expect("curl started");
        let get_body = String::from_utf8_lossy(&get_response.stdout);
        assert!(
            get_response.status.success() && get_body.contains("valeur-j4-423"),
            "GET RESTCONF : {get_body}"
        );

        let id = DeviceId::new("r1").expect("valid identifier");
        let history_log = server.log(Some(&id)).await.expect("history read");
        assert!(
            history_log
                .iter()
                .any(|commit| commit.author == "porte-test"),
            "the RESTCONF author must appear in the history"
        );
        let restconf_entry = history_log
            .iter()
            .find(|commit| commit.author == "porte-test")
            .expect("RESTCONF entry present in the history");
        assert!(
            restconf_entry.message.starts_with("restconf PUT "),
            "the history message starts with the gate and the operation : {}",
            restconf_entry.message
        );
        let transaction_marker = restconf_entry
            .message
            .lines()
            .last()
            .and_then(|line| line.strip_prefix("transaction "))
            .expect("transaction marker at end of message");
        assert_eq!(
            restconf_entry.message.matches(transaction_marker).count(),
            1,
            "a single occurrence of the final identifier must appear in the message : {}",
            restconf_entry.message
        );
        let mut confirmed_configuration = server
            .read_config(&id, None)
            .await
            .expect("current configuration read")
            .expect("configuration initialized");
        let name_path = nos_data::path::DataPath::parse("/nokia-conf:configure/system/name")
            .expect("valid leaf path");
        confirmed_configuration
            .define_text(&name_path, "valeur-confirmee-j4-423")
            .expect("valid confirmed value");
        let modification = nos_north::tls::NorthboundModification {
            device: Some(id.clone()),
            target: ModificationTarget::Wanted(confirmed_configuration),
        };
        let identity_listener = nos_north::tls::Identity::new_value(
            "porte-test",
            nos_north::tls::Method::Password,
            "127.0.0.1".parse().expect("valid IP"),
            nos_north::tls::Listener::Restconf,
        );
        let identity = nos_north::tls::Identity::new_value(
            "porte-test",
            nos_north::tls::Method::Password,
            "127.0.0.1".parse().expect("valid IP"),
            nos_north::tls::Listener::Netconf,
        )
        .with_session(7);
        let session = nos_north::tls::InfoSession {
            id: 7,
            identity,
            opened_at: now(),
            rpc_received: 1,
            rpc_in_error: 0,
        };
        let operations = nos_north::netconf_server::operations::OperationsNetconf::new_items(
            Arc::clone(&context),
        );
        let edit_candidate = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"><edit-config><target><candidate/></target><config><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>candidate-j4-423</name></system></configure></config></edit-config></rpc>"#;
        let candidate_edit_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                edit_candidate,
                &session,
            ),
        )
        .await
        .expect("bounded candidate edit-config");
        assert!(
            String::from_utf8_lossy(&candidate_edit_response.xml).contains("<ok"),
            "edit-config candidate : {}",
            String::from_utf8_lossy(&candidate_edit_response.xml)
        );
        let running_before_commit = server
            .read_config(&id, None)
            .await
            .expect("running read before commit")
            .expect("running initialized");
        assert_eq!(
            running_before_commit
                .obtain(&name_path)
                .and_then(|n| n.value())
                .map(|v| v.canonical_form()),
            Some("valeur-j4-423".to_owned()),
            "candidate edit-config does not modify running"
        );
        nos_north::tls::Core::set_lock(
            &*core,
            &session.identity,
            nos_north::tls::Datastore::Candidate,
        )
        .await
        .expect("candidate lock taken");
        let identity_other_session = nos_north::tls::Identity::new_value(
            "autre-session",
            nos_north::tls::Method::Password,
            "127.0.0.1".parse().expect("valid IP"),
            nos_north::tls::Listener::Netconf,
        )
        .with_session(8);
        let edit_locked = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="20"><edit-config><target><candidate/></target><config><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>refuse-sous-verrou-j4-423</name></system></configure></config></edit-config></rpc>"#;
        let session_other = nos_north::tls::InfoSession {
            id: 8,
            identity: identity_other_session.clone(),
            opened_at: now(),
            rpc_received: 1,
            rpc_in_error: 0,
        };
        let modification_denial = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                edit_locked,
                &session_other,
            ),
        )
        .await
        .expect("bounded concurrent candidate edit");
        assert!(
            String::from_utf8_lossy(&modification_denial.xml).contains("lock-denied"),
            "NETCONF candidate lock : {}",
            String::from_utf8_lossy(&modification_denial.xml)
        );
        let plan_locked = nos_north::tls::Core::prepare_candidate_plan(&*core, &session.identity)
            .await
            .expect("candidate plan prepared under lock");
        let publication_denial = nos_north::tls::Core::apply_plan(
            &*core,
            &identity_other_session,
            &plan_locked,
            &nos_north::tls::NorthCommitOptions::new_items("publication refused"),
        )
        .await;
        assert!(matches!(
            publication_denial,
            Err(NorthError::Protocol {
                label: nos_north::errors::ErrorLabel::LockDenied,
                ..
            })
        ));
        nos_north::tls::Core::release_lock(
            &*core,
            &session.identity,
            nos_north::tls::Datastore::Candidate,
        )
        .await
        .expect("candidate lock released");
        let commit_candidate = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="3"><commit/></rpc>"#;
        let candidate_commit_response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                commit_candidate,
                &session,
            ),
        )
        .await
        .expect("bounded candidate commit");
        let candidate_commit_body = String::from_utf8_lossy(&candidate_commit_response.xml);
        assert!(
            candidate_commit_body.contains("<ok"),
            "commit candidate : {candidate_commit_body}"
        );
        let running_after_commit = server
            .read_config(&id, None)
            .await
            .expect("running read after commit")
            .expect("running initialized after commit");
        assert_eq!(
            running_after_commit
                .obtain(&name_path)
                .and_then(|n| n.value())
                .map(|v| v.canonical_form()),
            Some("candidate-j4-423".to_owned()),
            "candidate commit publishes the change"
        );
        let history_candidate = server.log(Some(&id)).await.expect("candidate history read");
        assert!(
            history_candidate
                .iter()
                .any(|commit| commit.author == "porte-test"),
            "candidate commit writes an entry in the history"
        );
        let edit_abandon = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="4"><edit-config><target><candidate/></target><config><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>discard-j4-423</name></system></configure></config></edit-config></rpc>"#;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                edit_abandon,
                &session,
            ),
        )
        .await
        .expect("bounded candidate edit to discard");
        let abandon = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="5"><discard-changes/></rpc>"#;
        let response_abandon = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                abandon,
                &session,
            ),
        )
        .await
        .expect("bounded discard-changes");
        assert!(
            String::from_utf8_lossy(&response_abandon.xml).contains("<ok"),
            "discard-changes : {}",
            String::from_utf8_lossy(&response_abandon.xml)
        );
        let reading_candidate = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="6"><get-config><source><candidate/></source></get-config></rpc>"#;
        let candidate_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                reading_candidate,
                &session,
            ),
        )
        .await
        .expect("bounded candidate get-config");
        assert!(
            String::from_utf8_lossy(&candidate_response.xml).contains("candidate-j4-423"),
            "discard-changes resets candidate to the running level : {}",
            String::from_utf8_lossy(&candidate_response.xml)
        );
        let edit_expired = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7"><edit-config><target><candidate/></target><config><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>candidate-perime-j4-423</name></system></configure></config></edit-config></rpc>"#;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                edit_expired,
                &session,
            ),
        )
        .await
        .expect("bounded stale candidate edit");
        let mut running_external = server
            .read_config(&id, None)
            .await
            .expect("running re-read before external write")
            .expect("running present");
        running_external
            .define_text(&name_path, "running-externe-j4-423")
            .expect("valid external value");
        let plan_external = nos_north::tls::Core::prepare_plan(
            &*core,
            &identity_listener,
            vec![nos_north::tls::NorthboundModification {
                device: Some(id.clone()),
                target: ModificationTarget::Wanted(running_external),
            }],
        )
        .await
        .expect("concurrent running plan prepared");
        nos_north::tls::Core::apply_plan(
            &*core,
            &identity_listener,
            &plan_external,
            &nos_north::tls::NorthCommitOptions::new_items("concurrent write"),
        )
        .await
        .expect("concurrent running published");
        let commit_expired = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="8"><commit/></rpc>"#;
        let expired_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                commit_expired,
                &session,
            ),
        )
        .await
        .expect("bounded stale candidate commit");
        assert!(
            String::from_utf8_lossy(&expired_response.xml).contains("candidate-perime"),
            "commit on stale running : {}",
            String::from_utf8_lossy(&expired_response.xml)
        );
        nos_north::tls::Core::cancel_candidate(&*core, &session.identity)
            .await
            .expect("stale candidate discarded");
        let plan_confirmed =
            nos_north::tls::Core::prepare_plan(&*core, &identity_listener, vec![modification])
                .await
                .expect("confirmed commit plan prepared");
        let mut options_confirmed =
            nos_north::tls::NorthCommitOptions::new_items("restconf confirmed commit");
        options_confirmed.confirmed = Some(nos_north::tls::ConfirmedNorthbound {
            timeout: std::time::Duration::from_secs(30),
            persist: None,
        });
        let confirmed_result = nos_north::tls::Core::apply_plan(
            &*core,
            &identity_listener,
            &plan_confirmed,
            &options_confirmed,
        )
        .await
        .expect("confirmed commit applied");
        assert!(confirmed_result.version.is_none());
        let confirmed_state = nos_north::tls::Core::confirmation_state(&*core)
            .await
            .expect("confirmed commit state read")
            .expect("confirmation active");
        let waiting_expired = nos_txn::confirmed::MarkWait {
            id: confirmed_result.transaction,
            until: Timestamp(1),
            token: confirmed_state.persist.expect("persist-id present"),
            devices: vec![id.clone()],
            message: "gate confirmed commit".to_owned(),
        };
        server
            .store
            .validate_commit(NewCommit {
                author: "porte-test".to_owned(),
                message: nos_txn::confirmed::wait_message(&waiting_expired),
                timestamp: now(),
                changes: Vec::new(),
            })
            .expect("expired deadline persisted");
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><get-config><source><running/></source></get-config></rpc>"#;
        let netconf_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            nos_north::netconf_server::session::RpcProcessing::process_rpc(
                &operations,
                rpc,
                &session,
            ),
        )
        .await
        .expect("bounded get-config");
        let netconf_body = String::from_utf8_lossy(&netconf_response.xml);
        assert!(
            netconf_body.contains("running-externe-j4-423"),
            "get-config NETCONF : {netconf_body}"
        );
        let metrics = folder.join("metriques.prom");
        crate::observability::write_service_metrics(&metrics, &BTreeMap::new())
            .expect("metrics exposed");
        let exposition = std::fs::read_to_string(metrics).expect("exposition reread");
        assert!(
            exposition.contains("nos_requests_total{gate=\"restconf\",outcome=\"success\"}"),
            "RESTCONF counter missing: {exposition}"
        );
        https.stop().await;
        drop(operations);
        drop(context);
        drop(core_contract);
        drop(core);
        drop(server);
        let server_resumed = Arc::new(Server::open(&configuration).expect("server restarted"));
        let report_resumption = server_resumed
            .resume_at_startup()
            .await
            .expect("expired confirmation resumed before the gates");
        assert!(
            report_resumption.transactions.iter().any(|transaction| {
                transaction.id == confirmed_result.transaction
                    && transaction.devices.iter().any(|(device, issue)| {
                        device == &id
                            && matches!(
                                issue,
                                nos_txn::transaction::IssueResumption::WasCancelled
                                    | nos_txn::transaction::IssueResumption::Restored
                                    | nos_txn::transaction::IssueResumption::AlreadyCopied
                            )
                    })
            }),
            "the expired confirmation must be resolved before starting HTTPS"
        );
        let resumed_configuration = server_resumed
            .read_config(&id, None)
            .await
            .expect("copy re-read after resumption")
            .expect("copy restored");
        assert_eq!(
            resumed_configuration
                .obtain(&name_path)
                .and_then(|node| node.value())
                .map(nos_data::value::DataValue::canonical_form)
                .as_deref(),
            Some("running-externe-j4-423")
        );
        let core_resumed = ServerCore::new(Arc::clone(&server_resumed), Arc::clone(&schema_server));
        let core_resumed: Arc<dyn nos_north::tls::Core> = Arc::new(core_resumed);
        let mut users_resumed = nos_north::users::UserBase::empty();
        users_resumed
            .create("porte-test", "mot-de-passe-test-j4-423")
            .expect("resumed gate account created");
        let authenticator_resumed = nos_north::users::LocalAuthenticator::try_new(
            Arc::new(std::sync::RwLock::new(users_resumed)),
            Vec::new(),
            std::time::Duration::from_secs(30),
            1,
        )
        .expect("authenticator recreated");
        let resumed_context = Arc::new(nos_north::tls::ListenersContext::new(
            Arc::clone(&core_resumed),
            Arc::new(authenticator_resumed),
            nos_north::tls::ListenerLimits::default(),
        ));
        let action_path =
            nos_data::path::DataPath::parse("/ncs:devices/device[name='r1']/sync-from")
                .expect("valid action path");
        let action_request = nos_north::restconf::data::RestconfRequest {
            method: nos_north::restconf::request::HttpMethod::Post,
            uri: "/restconf/data/ncs:devices/device=r1/sync-from".to_owned(),
            in_headers: Vec::new(),
            body: Vec::new(),
            identity: session.identity.clone(),
        };
        let action_response = nos_north::restconf::operations::execute_action(
            &resumed_context,
            &action_request,
            &nos_north::tls::NorthboundTarget::Server(action_path),
        )
        .await;
        assert_eq!(
            action_response.status,
            200,
            "action RESTCONF sync-from : {}",
            String::from_utf8_lossy(&action_response.body)
        );
        let action_body = String::from_utf8_lossy(&action_response.body);
        assert!(
            action_body.contains("sync-result")
                && action_body.contains("device")
                && action_body.contains("r1")
                && action_body.contains("result")
                && action_body.contains("true"),
            "sync-from result according to the tailf-ncs model : {action_body}"
        );
        let configuration_sync = server_resumed
            .read_config(&id, None)
            .await
            .expect("configuration re-read after sync-from")
            .expect("synchronized configuration present");
        assert_eq!(
            configuration_sync
                .obtain(&name_path)
                .and_then(|node| node.value())
                .map(nos_data::value::DataValue::canonical_form)
                .as_deref(),
            Some("running-externe-j4-423"),
            "sync-from aligns the local copy with the simulator"
        );
        drop(simulator);
        let _ = std::fs::remove_dir_all(folder);
    }

    struct DeviceFixtureCallback {
        effect: nos_services::template::evaluation::DeviceEffect,
    }

    impl ServiceCallback for DeviceFixtureCallback {
        fn create(
            &self,
            _: &TemplateContext<'_>,
        ) -> Result<Effects, nos_services::errors::ServiceError> {
            Ok(Effects::new(vec![self.effect.clone()]))
        }

        fn dependencies(&self) -> Vec<String> {
            vec!["/".to_owned()]
        }
    }

    #[tokio::test]
    async fn check_sync_service_rereads_real_configuration_by_netconf() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("user variable defined");
        let secret = std::env::var(var_p).expect("secret variable defined");
        let sim = start_nokia_simulator(&user, &secret).await;
        let port = sim.address().port().to_string();
        let fingerprint_host = sim.fingerprint_host_key();
        let folder = folder_test("check-sync-netconf-service");
        let config = Configuration {
            data: folder.join("donnees"),
            cache_schemas: folder.join("cache"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Server::open(&config).expect("server opened");
        let (code, _, errors) = execute_without_secret(
            &[
                "device",
                "r1",
                "add",
                "--host",
                "127.0.0.1",
                "--port",
                &port,
                "--profile",
                "nokia-sros",
                "--host-fingerprint",
                &fingerprint_host,
                "--var-user",
                var_u,
                "--var-password",
                var_p,
            ],
            &server,
            &secret,
        )
        .await;
        assert_eq!(code, ExitCode::Success, "{errors}");
        let (code, _, errors) =
            execute_without_secret(&["device", "r1", "sync-from"], &server, &secret).await;
        assert_eq!(code, ExitCode::Success, "{errors}");

        let yang_ncs = r#"module tailf-ncs { yang-version 1.1; namespace "http://tail-f.com/yang/ncs"; prefix ncs; extension servicepoint { argument name; } }"#;
        let yang_service = r#"module service-fixture { yang-version 1.1; namespace "urn:service:fixture"; prefix sf;
            import tailf-ncs { prefix ncs; }
            list service { key name; ncs:servicepoint "vpn-service"; leaf name { type string; } }
        }"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang_ncs, nos_yang::context::FormatSource::Yang)
                .and_then(|c| {
                    c.add_module_text(yang_service, nos_yang::context::FormatSource::Yang)
                })
                .and_then(ContextBuilder::compile)
                .expect("compiled service schema"),
        );
        server
            .schemas_services
            .by_package
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("service-fixture".to_owned(), schema);
        let effect = nos_services::template::evaluation::DeviceEffect {
            device: "r1".to_owned(),
            path: nos_data::path::DataPath::parse(
                "/nokia-conf:configure/nokia-conf:system/nokia-conf:name",
            )
            .expect("valid configuration path"),
            operation: nos_services::template::OperationTemplate::Replacement,
            value: Some(nos_data::value::DataValue::Chain("sr-service".to_owned())),
            insertion: None,
        };
        server
            .services_registry
            .record(
                "vpn-service",
                Implementation::Callback(Arc::new(DeviceFixtureCallback { effect })),
            )
            .expect("callback registered");
        let request = nos_north::commands::ServiceRequest::Create {
            point: "vpn-service".to_owned(),
            data_xml: "<service xmlns=\"urn:service:fixture\"><name>x</name></service>".to_owned(),
        };
        let project = server
            .compute_service(&request, nos_services::preview::PreviewFormat::Diff, false)
            .await
            .expect("service scheduled");
        assert!(!project.empty);
        let (first_one, second) = tokio::join!(
            server.apply_service(
                &request,
                project.fingerprint,
                "concurrent creation",
                "alice"
            ),
            server.apply_service(
                &request,
                project.fingerprint,
                "concurrent creation",
                "alice"
            ),
        );
        assert!(
            first_one.is_ok() || second.is_ok(),
            "a concurrent apply must succeed or report a conflict"
        );
        if let (Ok(a), Ok(b)) = (&first_one, &second) {
            assert_ne!(
                a.devices.is_empty(),
                b.devices.is_empty(),
                "the second apply must recompute under lock and become a no-op"
            );
        }
        assert!(matches!(
            server
                .verify_service_sync("vpn-service", "x")
                .await
                .expect("check-sync re-reads the device"),
            nos_services::redeployment::ServiceSyncState::Synced
        ));
        sim.stop().await;
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: BRIEF-TEST-1
    #[tokio::test]
    async fn assembly_new_store_and_empty_list() {
        let folder = std::env::temp_dir().join(format!("nos-server-neuf-{}", std::process::id()));
        let cache = std::env::temp_dir().join(format!("nos-cache-neuf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let _ = std::fs::remove_dir_all(&cache);
        let config = Configuration {
            data: folder.clone(),
            cache_schemas: cache.clone(),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Server::open(&config).expect("new store opened");
        let list = server.list_devices().await.expect("inventory listed");
        assert!(list.is_empty());

        let mut output = Vec::new();
        let mut errors = Vec::new();
        let code = execute(
            &args_vec(&["device", "list"]),
            &server,
            &mut output,
            &mut errors,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert!(output.is_empty());
        assert!(errors.is_empty());

        let _ = std::fs::remove_dir_all(folder);
        let _ = std::fs::remove_dir_all(cache);
    }

    #[tokio::test]
    async fn connection_services_reads_store_and_returns_point_errors() {
        let folder = folder_test("services-moteur");
        let cache = folder.join("cache");
        let config = Configuration {
            data: folder.join("donnees"),
            cache_schemas: cache,
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            packages: None,
            substitute: None,
            ..Configuration::default()
        };
        let server = Server::open(&config).expect("new store opened");
        assert!(
            server
                .memory_service()
                .expect("empty memory")
                .instances()
                .is_empty()
        );
        let list = server
            .list_services()
            .await
            .expect("list read from the store");
        assert!(list.points.is_empty());
        assert!(list.packages.is_empty());
        let request = nos_north::commands::ServiceRequest::Create {
            point: "absent".to_owned(),
            data_xml: "<objet/>".to_owned(),
        };
        assert!(
            server
                .compute_service(&request, nos_services::preview::PreviewFormat::Diff, false)
                .await
                .is_err()
        );
        assert!(
            server
                .apply_service(&request, None, "", "alice")
                .await
                .is_err()
        );
        assert!(server.verify_service_sync("absent", "x").await.is_err());
        assert!(
            server
                .modifications_service(
                    "absent",
                    "x",
                    false,
                    nos_services::preview::FormatModifications::Cli
                )
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn decode_service_accepts_envelope_xml_and_refuses_invalid_xml() {
        let yang = r#"module service-fixture { yang-version 1.1; namespace "urn:service:fixture"; prefix sf;
            list service { key name; leaf name { type string; } leaf value { type string; } }
        }"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, nos_yang::context::FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .expect("compiled schema"),
        );
        let folder = folder_test("decode-service");
        let server = Server::open(&Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("cache"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            packages: None,
            substitute: None,
            ..Configuration::default()
        })
        .expect("server opened");
        let tree = server
            .load_service_data(
                "<service xmlns=\"urn:service:fixture\"><name>x</name><value>y</value></service>",
                &schema,
            )
            .expect("instance decoded");
        assert_eq!(tree.roots().len(), 1);
        assert!(server.load_service_data("<service", &schema).is_err());
        let _ = std::fs::remove_dir_all(folder);
    }

    #[tokio::test]
    async fn persistent_service_creation_without_device_via_j2_annexes() {
        let yang_tailf = r#"module tailf-ncs { yang-version 1.1; namespace "http://tail-f.com/yang/ncs"; prefix ncs; extension servicepoint { argument name; } }"#;
        let yang_service = r#"module service-fixture { yang-version 1.1; namespace "urn:service:fixture"; prefix sf;
            import tailf-ncs { prefix ncs; }
            list service { key name; ncs:servicepoint "vpn-service"; leaf name { type string; } }
        }"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang_tailf, nos_yang::context::FormatSource::Yang)
                .and_then(|c| {
                    c.add_module_text(yang_service, nos_yang::context::FormatSource::Yang)
                })
                .and_then(ContextBuilder::compile)
                .expect("compiled service schema"),
        );
        let folder = folder_test("service-persistant");
        let config = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("cache"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            packages: None,
            substitute: None,
            ..Configuration::default()
        };
        let server = Server::open(&config).expect("server opened");
        server
            .schemas_services
            .by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("service-fixture".to_owned(), Arc::clone(&schema));
        let template = Template::parse("empty", "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\" servicepoint=\"vpn-service\"/>").expect("template parsed");
        server
            .services_registry
            .record_template(template)
            .expect("template registered");
        let request = nos_north::commands::ServiceRequest::Create {
            point: "vpn-service".to_owned(),
            data_xml: "<service xmlns=\"urn:service:fixture\"><name>x</name></service>".to_owned(),
        };
        let project = server
            .compute_service(&request, nos_services::preview::PreviewFormat::Xml, false)
            .await
            .expect("dry-run computed");
        assert!(project.empty);
        assert!(project.memory_modified);
        let report = server
            .apply_service(&request, project.fingerprint, "service creation", "alice")
            .await
            .expect("annex-only apply");
        assert!(report.version.is_some());
        assert_eq!(
            server
                .store
                .annex_keys("service_memoire/")
                .expect("annex created")
                .len(),
            1
        );
        let list = server.list_services().await.expect("instances listed");
        assert_eq!(list.points[0].instances, vec!["x"]);
        assert!(
            server
                .modifications_service(
                    "vpn-service",
                    "x",
                    false,
                    nos_services::preview::FormatModifications::Cli
                )
                .await
                .expect("changes read")
                .is_empty()
        );
        assert!(matches!(
            server
                .verify_service_sync("vpn-service", "x")
                .await
                .expect("sync verified"),
            nos_services::redeployment::ServiceSyncState::Synced
        ));
        let modification = nos_north::commands::ServiceRequest::Modify {
            point: "vpn-service".to_owned(),
            key: "x".to_owned(),
            data_xml: "<service xmlns=\"urn:service:fixture\"><name>x</name></service>".to_owned(),
        };
        let project_modification = server
            .compute_service(
                &modification,
                nos_services::preview::PreviewFormat::Diff,
                false,
            )
            .await
            .expect("change computed");
        assert!(project_modification.empty);
        let redeployment = nos_north::commands::ServiceRequest::Redeploy {
            point: "vpn-service".to_owned(),
            key: "x".to_owned(),
        };
        assert!(
            server
                .compute_service(
                    &redeployment,
                    nos_services::preview::PreviewFormat::Diff,
                    false
                )
                .await
                .expect("re-deploy computed")
                .empty
        );
        let deletion = nos_north::commands::ServiceRequest::Delete {
            point: "vpn-service".to_owned(),
            key: "x".to_owned(),
        };
        let report_deleted = server
            .apply_service(&deletion, None, "service removal", "alice")
            .await
            .expect("removal applied");
        assert!(report_deleted.version.is_some());
        let keys = server
            .store
            .annex_keys("service_memoire/")
            .expect("memory annex written");
        assert!(keys.is_empty());
        drop(server);
        let service = Server::open(&config).expect("restart succeeded");
        assert_eq!(
            service
                .memory_service()
                .expect("memory reloaded")
                .instances()
                .len(),
            0
        );
        let _ = std::fs::remove_dir_all(folder);
    }

    #[tokio::test]
    async fn server_configuration_candidate_commits_and_reads_from_versioned_annex() {
        let package = r#"module example-cfs { yang-version 1.1; namespace "urn:example:cfs"; prefix cfs;
            import tailf-ncs { prefix ncs; }
            augment /ncs:services {
                list dispatch-map { key router; must "router != 'invalid'"; leaf router { type string; } leaf rfs-node { type leafref { path "/ncs:devices/ncs:device/ncs:name"; } } }
                list my-service { key cust; leaf cust { type uint32; } uses ncs:service-data; ncs:servicepoint my-service-servicepoint; leaf pe { type leafref { path "../../dispatch-map/router"; } } }
            }
        }"#;
        let schema = Arc::new(
            Ok::<_, nos_yang::errors::YangError>(ContextBuilder::new())
                .and_then(|builder| {
                    nos_compat::ncs_models::EMBEDDED_YANG_MODELS
                        .iter()
                        .try_fold(builder, |builder, (_, model)| {
                            builder.add_module_text(model, nos_yang::context::FormatSource::Yang)
                        })
                })
                .and_then(|builder| {
                    builder.add_module_text(package, nos_yang::context::FormatSource::Yang)
                })
                .and_then(ContextBuilder::compile)
                .expect("NSO-shaped package schema compiles"),
        );
        let folder = folder_test("server-config-candidate");
        let server = Arc::new(
            Server::open(&Configuration {
                data: folder.join("data"),
                cache_schemas: folder.join("cache"),
                profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
                packages: None,
                substitute: None,
                ..Configuration::default()
            })
            .expect("server opened"),
        );
        let core = ServerCore::new(server, schema);
        let schema_service_point = core
            .schema_server
            .node("/tailf-ncs:services/example-cfs:my-service")
            .expect("service list schema path resolves")
            .service_point();
        assert_eq!(
            schema_service_point.as_deref(),
            Some("my-service-servicepoint")
        );
        let mixed = nos_data::codec_xml::decoder_edition_xml(
            &core.schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:cfs="urn:example:cfs"><ncs:services><cfs:dispatch-map><cfs:router>sros1</cfs:router></cfs:dispatch-map><cfs:my-service><cfs:cust>100</cfs:cust></cfs:my-service></ncs:services></data>"#,
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .expect("NSO-shaped mixed edit decodes");
        let (service_part, config_part) = core.split_service_edition(&mixed);
        assert!(
            service_part.is_some(),
            "the nested servicepoint is detected in {mixed:?}"
        );
        assert!(config_part.is_some(), "dispatch-map remains server config");
        let identity = nos_north::tls::Identity::new_value(
            "writer",
            nos_north::tls::Method::Password,
            "127.0.0.1".parse().expect("loopback address"),
            nos_north::tls::Listener::Netconf,
        )
        .with_session(44);
        struct DispatchMapReader;
        impl ServiceCallback for DispatchMapReader {
            fn create(
                &self,
                context: &nos_services::template::evaluation::TemplateContext<'_>,
            ) -> Result<
                nos_services::template::evaluation::Effects,
                nos_services::errors::ServiceError,
            > {
                let path = nos_data::path::DataPath::parse(
                    "/tailf-ncs:services/example-cfs:dispatch-map[router='sros1']/router",
                )
                .map_err(|error| {
                    nos_services::errors::ServiceError::CallbackFailed {
                        point: "my-service-servicepoint".to_owned(),
                        reason: error.to_string(),
                    }
                })?;
                let value = context
                    .data()
                    .obtain(&path)
                    .and_then(|node| node.value())
                    .map(nos_data::value::DataValue::canonical_form);
                if value.as_deref() != Some("sros1") {
                    return Err(nos_services::errors::ServiceError::CallbackFailed {
                        point: "my-service-servicepoint".to_owned(),
                        reason: "the dispatch map is missing from service data".to_owned(),
                    });
                }
                Ok(nos_services::template::evaluation::Effects::new(Vec::new()))
            }
        }
        core.server
            .schemas_services
            .by_package
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("example-cfs".to_owned(), Arc::clone(&core.schema_server));
        core.server
            .services_registry
            .record(
                "my-service-servicepoint",
                Implementation::Callback(Arc::new(DispatchMapReader)),
            )
            .expect("servicepoint callback registered");
        nos_north::tls::Core::modify_candidate(
            &core,
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: ModificationTarget::Edition(mixed.clone()),
            }],
        )
        .await
        .expect("mixed server and service edit enters the candidate");
        let candidate = nos_north::tls::Core::read_config(
            &core,
            &identity,
            nos_north::tls::Datastore::Candidate,
            &nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            nos_north::tls::ReadVersion::Current,
        )
        .await
        .expect("mixed candidate is readable")
        .expect("candidate tree exists");
        assert!(
            candidate
                .obtain(
                    &nos_data::path::DataPath::parse(
                        "/tailf-ncs:services/example-cfs:dispatch-map[router='sros1']/router",
                    )
                    .expect("nested server config candidate path")
                )
                .is_some(),
            "candidate paths: {:?}",
            candidate
                .browse()
                .map(|(path, _)| path.to_string())
                .collect::<Vec<_>>()
        );
        assert!(
            candidate
                .obtain(
                    &nos_data::path::DataPath::parse(
                        "/tailf-ncs:services/example-cfs:my-service[cust='100']/cust",
                    )
                    .expect("nested service candidate path")
                )
                .is_some()
        );
        let mixed_plan = nos_north::tls::Core::prepare_candidate_plan(&core, &identity)
            .await
            .expect("mixed service and server configuration candidate plans");
        let mut mixed_dry_run =
            nos_north::tls::NorthCommitOptions::new_items("mixed service dry-run");
        mixed_dry_run.without_effect = true;
        let mixed_preview =
            nos_north::tls::Core::apply_plan(&core, &identity, &mixed_plan, &mixed_dry_run)
                .await
                .expect("mixed service dry-run succeeds");
        assert!(mixed_preview.plan_text.is_some());
        assert!(
            core.server
                .store
                .read_annex(SERVER_CONFIG_ANNEX_KEY)
                .expect("server config annex is readable")
                .is_none()
        );
        let mixed_commit = nos_north::tls::Core::apply_plan(
            &core,
            &identity,
            &mixed_plan,
            &nos_north::tls::NorthCommitOptions::new_items("mixed service commit"),
        )
        .await
        .expect("mixed service and server configuration commit applies");
        assert!(mixed_commit.version.is_some());
        let mixed_running = nos_north::tls::Core::read_config(
            &core,
            &identity,
            nos_north::tls::Datastore::Running,
            &nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            nos_north::tls::ReadVersion::Current,
        )
        .await
        .expect("mixed running tree is readable")
        .expect("running tree exists");
        assert!(
            mixed_running
                .obtain(
                    &nos_data::path::DataPath::parse(
                        "/tailf-ncs:services/example-cfs:dispatch-map[router='sros1']/router",
                    )
                    .expect("committed dispatch map path")
                )
                .is_some()
        );
        assert!(
            mixed_running
                .obtain(
                    &nos_data::path::DataPath::parse(
                        "/tailf-ncs:services/example-cfs:my-service[cust='100']/cust",
                    )
                    .expect("committed service path")
                )
                .is_some()
        );
        assert_eq!(
            core.server
                .store
                .annex_keys(DATA_ANNEX_PREFIX)
                .expect("service data annex is readable")
                .len(),
            1
        );
        let edit = |router: &str| {
            nos_data::codec_xml::decoder_edition_xml(
                &core.schema_server,
                format!(
                    "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:ncs=\"http://tail-f.com/ns/ncs\" xmlns:cfs=\"urn:example:cfs\"><ncs:services><cfs:dispatch-map><cfs:router>{router}</cfs:router></cfs:dispatch-map></ncs:services></data>"
                )
                .as_bytes(),
                &nos_data::codec_xml::DecodingOptions::default(),
            )
            .expect("server config edit decodes")
        };
        let modification = nos_north::tls::NorthboundModification {
            device: None,
            target: ModificationTarget::Edition(edit("sros1")),
        };
        nos_north::tls::Core::modify_candidate(&core, &identity, vec![modification])
            .await
            .expect("server configuration enters candidate");
        let planned = nos_north::tls::Core::prepare_candidate_plan(&core, &identity)
            .await
            .expect("server-only candidate plans without a device");
        let annex_before_dry_run = core
            .server
            .store
            .read_annex(SERVER_CONFIG_ANNEX_KEY)
            .expect("server config annex is readable");
        let mut dry_run =
            nos_north::tls::NorthCommitOptions::new_items("server configuration dry-run");
        dry_run.without_effect = true;
        let preview = nos_north::tls::Core::apply_plan(&core, &identity, &planned, &dry_run)
            .await
            .expect("server configuration dry-run succeeds");
        assert!(preview.plan_text.is_some());
        assert_eq!(
            core.server
                .store
                .read_annex(SERVER_CONFIG_ANNEX_KEY)
                .expect("server config annex is readable"),
            annex_before_dry_run
        );
        let committed = nos_north::tls::Core::apply_plan(
            &core,
            &identity,
            &planned,
            &nos_north::tls::NorthCommitOptions::new_items("server configuration commit"),
        )
        .await
        .expect("server-only annex commit applies");
        assert!(committed.version.is_some());
        let running = nos_north::tls::Core::read_config(
            &core,
            &identity,
            nos_north::tls::Datastore::Running,
            &nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            nos_north::tls::ReadVersion::Current,
        )
        .await
        .expect("server configuration reads")
        .expect("running tree exists");
        let router = nos_data::path::DataPath::parse(
            "/tailf-ncs:services/example-cfs:dispatch-map[router='sros1']/router",
        )
        .expect("router path");
        assert_eq!(
            running
                .obtain(&router)
                .and_then(|node| node.value())
                .map(nos_data::value::DataValue::canonical_form),
            Some("sros1".to_owned())
        );
        let separate_service = nos_north::commands::ServiceRequest::Create {
            point: "my-service-servicepoint".to_owned(),
            data_xml: "<ncs:services xmlns:ncs=\"http://tail-f.com/ns/ncs\" xmlns:cfs=\"urn:example:cfs\"><cfs:my-service><cfs:cust>101</cfs:cust></cfs:my-service></ncs:services>"
                .to_owned(),
        };
        let separate_plan = core
            .server
            .compute_service(
                &separate_service,
                nos_services::preview::PreviewFormat::Diff,
                false,
            )
            .await
            .expect("service reads committed dispatch map in a later commit");
        let separate_commit = core
            .server
            .apply_service(
                &separate_service,
                separate_plan.fingerprint,
                "separate service commit",
                "writer",
            )
            .await
            .expect("separate service commit applies");
        assert!(separate_commit.version.is_some());
        let second_modification = nos_north::tls::NorthboundModification {
            device: None,
            target: ModificationTarget::Edition(edit("sros2")),
        };
        nos_north::tls::Core::modify_candidate(&core, &identity, vec![second_modification])
            .await
            .expect("second server config enters candidate");
        let second_plan = nos_north::tls::Core::prepare_candidate_plan(&core, &identity)
            .await
            .expect("second server-only plan prepared");
        nos_north::tls::Core::apply_plan(
            &core,
            &identity,
            &second_plan,
            &nos_north::tls::NorthCommitOptions::new_items("second server configuration commit"),
        )
        .await
        .expect("second server-only commit applies");
        nos_north::tls::Core::rollback_candidate(
            &core,
            &identity,
            committed.version.expect("first commit version"),
        )
        .await
        .expect("server config rollback enters candidate");
        let rollback_plan = nos_north::tls::Core::prepare_candidate_plan(&core, &identity)
            .await
            .expect("server-only rollback plan prepared");
        nos_north::tls::Core::apply_plan(
            &core,
            &identity,
            &rollback_plan,
            &nos_north::tls::NorthCommitOptions::new_items("server configuration rollback"),
        )
        .await
        .expect("server-only rollback applies");
        let after_rollback = nos_north::tls::Core::read_config(
            &core,
            &identity,
            nos_north::tls::Datastore::Running,
            &nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            nos_north::tls::ReadVersion::Current,
        )
        .await
        .expect("server configuration reads after rollback")
        .expect("running tree exists");
        assert!(after_rollback.obtain(&router).is_some());
        let nested_service = nos_data::path::DataPath::parse(
            "/tailf-ncs:services/example-cfs:my-service[cust='100']/cust",
        )
        .expect("nested service path after rollback");
        assert!(after_rollback.obtain(&nested_service).is_some());
        assert!(
            after_rollback
                .obtain(
                    &nos_data::path::DataPath::parse(
                        "/ncs:services/example-cfs:dispatch-map[router='sros2']/router",
                    )
                    .expect("second router path")
                )
                .is_none()
        );
        let redeploy = nos_north::commands::ServiceRequest::Redeploy {
            point: "my-service-servicepoint".to_owned(),
            key: "100".to_owned(),
        };
        let redeploy_plan = core
            .server
            .compute_service(&redeploy, nos_services::preview::PreviewFormat::Diff, false)
            .await
            .expect("nested service redeploy reads server configuration");
        core.server
            .apply_service(
                &redeploy,
                redeploy_plan.fingerprint,
                "nested service redeploy",
                "writer",
            )
            .await
            .expect("nested service redeploy applies");
        let deletion = nos_north::commands::ServiceRequest::Delete {
            point: "my-service-servicepoint".to_owned(),
            key: "100".to_owned(),
        };
        core.server
            .apply_service(&deletion, None, "nested service delete", "writer")
            .await
            .expect("nested service delete applies");
        let after_delete = nos_north::tls::Core::read_config(
            &core,
            &identity,
            nos_north::tls::Datastore::Running,
            &nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            nos_north::tls::ReadVersion::Current,
        )
        .await
        .expect("running tree is readable after service deletion")
        .expect("running tree exists");
        assert!(after_delete.obtain(&nested_service).is_none());
        let invalid = nos_data::codec_xml::decoder_edition_xml(
            &core.schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:cfs="urn:example:cfs"><ncs:services><cfs:dispatch-map><cfs:router>invalid</cfs:router><cfs:rfs-node>missing-device</cfs:rfs-node></cfs:dispatch-map></ncs:services></data>"#,
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .expect("invalid server config edit decodes before YANG validation");
        nos_north::tls::Core::modify_candidate(
            &core,
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: ModificationTarget::Edition(invalid),
            }],
        )
        .await
        .expect("invalid leafref enters candidate for validation");
        assert!(
            nos_north::tls::Core::prepare_candidate_plan(&core, &identity)
                .await
                .is_err()
        );
        nos_north::tls::Core::cancel_candidate(&core, &identity)
            .await
            .expect("invalid must candidate is discarded");
        let invalid_leafref = nos_data::codec_xml::decoder_edition_xml(
            &core.schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:cfs="urn:example:cfs"><ncs:services><cfs:dispatch-map><cfs:router>missing-inventory</cfs:router><cfs:rfs-node>missing-device</cfs:rfs-node></cfs:dispatch-map></ncs:services></data>"#,
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .expect("invalid inventory leafref edit decodes before YANG validation");
        nos_north::tls::Core::modify_candidate(
            &core,
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: ModificationTarget::Edition(invalid_leafref),
            }],
        )
        .await
        .expect("invalid inventory leafref enters candidate for validation");
        assert!(
            nos_north::tls::Core::prepare_candidate_plan(&core, &identity)
                .await
                .is_err()
        );
        let after_invalid = nos_north::tls::Core::read_config(
            &core,
            &identity,
            nos_north::tls::Datastore::Running,
            &nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
            nos_north::tls::ReadVersion::Current,
        )
        .await
        .expect("running config remains readable")
        .expect("running tree exists");
        assert!(after_invalid.obtain(&router).is_some());
        assert!(
            after_invalid
                .obtain(
                    &nos_data::path::DataPath::parse(
                        "/tailf-ncs:services/example-cfs:dispatch-map[router='invalid']/rfs-node",
                    )
                    .expect("invalid leafref path")
                )
                .is_none()
        );
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: BRIEF-SEC-2, BRIEF-SEC-5
    #[tokio::test]
    async fn transaction_state_new_does_not_claim_master_key() {
        let folder =
            std::env::temp_dir().join(format!("nos-server-j2-etat-{}", std::process::id()));
        let cache = std::env::temp_dir().join(format!("nos-cache-j2-etat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let _ = std::fs::remove_dir_all(&cache);
        let config = Configuration {
            data: folder.clone(),
            cache_schemas: cache.clone(),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Server::open(&config).expect("new store opened");
        let mut output = Vec::new();
        let mut errors = Vec::new();
        let code = execute_j2(
            &args_vec(&["transaction", "state"]),
            &server,
            &mut output,
            &mut errors,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert!(errors.is_empty());
        let _ = std::fs::remove_dir_all(folder);
        let _ = std::fs::remove_dir_all(cache);
    }

    // requirement: BRIEF-TEST-1
    #[test]
    fn clock_does_not_return_zero_in_normal_run() {
        assert!(now().0 > 0);
    }

    async fn execute_without_secret(
        args: &[&str],
        server: &Server,
        secret: &str,
    ) -> (ExitCode, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute(&args_vec(args), server, &mut out, &mut err).await;
        let out_text = String::from_utf8_lossy(&out).into_owned();
        let err_text = String::from_utf8_lossy(&err).into_owned();
        assert!(
            !out_text.contains(secret),
            "secret leak on standard output for {args:?}"
        );
        assert!(
            !err_text.contains(secret),
            "secret leak on error output for {args:?}"
        );
        (code, out_text, err_text)
    }

    // requirement: BRIEF-TEST-1, BRIEF-SEC-1
    #[tokio::test]
    async fn traversal_end_to_end_with_netconf_simulator() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("CARGO_PKG_NAME defined by cargo");
        let secret = std::env::var(var_p).expect("CARGO_MANIFEST_DIR defined by cargo");

        let sim = start_nokia_simulator(&user, &secret).await;
        let port = sim.address().port().to_string();
        let fingerprint_host = sim.fingerprint_host_key();

        let root_temp = std::env::temp_dir().join(format!("nos-server-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_temp);
        let config = Configuration {
            data: root_temp.join("donnees"),
            cache_schemas: root_temp.join("cache-schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };

        let server = Server::open(&config).expect("server opening");
        let id_r1 = DeviceId::new("r1").expect("valid id r1");

        // 1. Adding device r1
        let (code, out, _err) = execute_without_secret(
            &[
                "device",
                "r1",
                "add",
                "--host",
                "127.0.0.1",
                "--port",
                &port,
                "--profile",
                "nokia-sros",
                "--host-fingerprint",
                &fingerprint_host,
                "--var-user",
                var_u,
                "--var-password",
                var_p,
            ],
            &server,
            &secret,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert!(out.contains("r1: added"));

        // 2. Before sync, check-sync reports "never synchronized"
        let (code, out, _err) =
            execute_without_secret(&["device", "r1", "check-sync"], &server, &secret).await;
        assert_eq!(code, ExitCode::Drift);
        assert!(out.contains("never synchronized"));

        // 3. charger-modeles and reuse of the ContexteYang as long as the hash does not change
        let (code, out, err) =
            execute_without_secret(&["device", "r1", "load-models"], &server, &secret).await;
        assert_eq!(code, ExitCode::Success, "err: {err}");
        assert!(out.contains("r1: models loaded"));

        let ctx1 = server.models(&id_r1).await.expect("context 1");
        let ctx2 = server.models(&id_r1).await.expect("context 2");
        assert!(
            Arc::ptr_eq(&ctx1, &ctx2),
            "the compiled ContexteYang must be reused as long as the fingerprint does not change"
        );

        // 4. sync-from
        let (code, out, err) =
            execute_without_secret(&["device", "r1", "sync-from"], &server, &secret).await;
        assert_eq!(code, ExitCode::Success, "err: {err}");
        assert!(out.contains("r1: synchronized"));

        // 5. show-config
        let (code, out, _err) =
            execute_without_secret(&["device", "r1", "show-config"], &server, &secret).await;
        assert_eq!(code, ExitCode::Success);
        assert!(out.contains("<name>sr-initial</name>"));

        // 6. plan (offline, including on a new Server instance)
        drop(server);
        let serveur2 = Server::open(&config).expect("reopening server");
        let (code, texte_plan, err) = execute_without_secret(
            &[
                "device",
                "r1",
                "plan",
                "--set",
                "/nokia-conf:configure/system/name=sr-modifie",
            ],
            &serveur2,
            &secret,
        )
        .await;
        assert_eq!(code, ExitCode::Success, "err: {err}");
        assert!(texte_plan.contains("sr-modifie"));
        assert!(texte_plan.contains("fingerprint:"));

        // 7. apply
        let (code, out, err) = execute_without_secret(
            &[
                "device",
                "r1",
                "apply",
                "--set",
                "/nokia-conf:configure/system/name=sr-modifie",
                "--message",
                "rename system",
            ],
            &serveur2,
            &secret,
        )
        .await;
        assert_eq!(code, ExitCode::Success, "err: {err}");
        assert!(out.contains("appliqué : équipement r1"));

        // 8. check-sync and compare-config ("in phase")
        let (code, out, _err) =
            execute_without_secret(&["device", "r1", "check-sync"], &serveur2, &secret).await;
        assert_eq!(code, ExitCode::Success);
        assert!(out.contains("r1: in sync"));

        let (code, out, _err) =
            execute_without_secret(&["device", "r1", "compare-config"], &serveur2, &secret).await;
        assert_eq!(code, ExitCode::Success);
        assert!(out.is_empty());

        // 9. history and detail of the last commit
        let (code, texte_hist, _err) =
            execute_without_secret(&["history"], &serveur2, &secret).await;
        assert_eq!(code, ExitCode::Success);
        assert!(texte_hist.contains("rename system"));

        let last = serveur2
            .store
            .last_commit()
            .expect("reading last commit")
            .expect("at least one commit");
        let number_str = last.0.to_string();
        let (code, texte_detail, err) = execute_without_secret(
            &["history", &number_str, "--device", "r1"],
            &serveur2,
            &secret,
        )
        .await;
        assert_eq!(code, ExitCode::Success, "err: {err}");
        assert!(texte_detail.contains("rename system"));
        assert!(texte_detail.contains("sr-modifie"));

        // 10. Induced drift: out-of-band change on the simulator, then check-sync and compare-config
        let xml_derived = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>sr-derive</name></system></configure></data>"#;
        sim.replace_config(
            Datastore::Running,
            NodeXml::parse(xml_derived).expect("valid drift xml"),
        );
        let (code, out, _err) =
            execute_without_secret(&["device", "r1", "check-sync"], &serveur2, &secret).await;
        assert_eq!(code, ExitCode::Drift);
        assert!(out.contains("differs from the stored copy"));

        let (code, out, _err) =
            execute_without_secret(&["device", "r1", "compare-config"], &serveur2, &secret).await;
        assert_eq!(code, ExitCode::Drift);
        assert!(out.contains("sr-derive"));

        sim.stop().await;
        let _ = std::fs::remove_dir_all(root_temp);
    }

    // requirement: BRIEF-TEST-1
    #[tokio::test]
    async fn two_devices_same_models_and_commit_detail() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("CARGO_PKG_NAME defined by cargo");
        let secret = std::env::var(var_p).expect("CARGO_MANIFEST_DIR defined by cargo");

        let sim = start_nokia_simulator(&user, &secret).await;
        let port = sim.address().port().to_string();
        let fingerprint_host = sim.fingerprint_host_key();

        let root_temp = std::env::temp_dir().join(format!("nos-server-2eq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_temp);
        let config = Configuration {
            data: root_temp.join("donnees"),
            cache_schemas: root_temp.join("cache-schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };

        let server = Server::open(&config).expect("server opening");
        let id_r1 = DeviceId::new("r1").expect("valid id r1");
        let id_r2 = DeviceId::new("r2").expect("valid id r2");

        for id in ["r1", "r2"] {
            let (code, _out, err) = execute_without_secret(
                &[
                    "device",
                    id,
                    "add",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    &port,
                    "--profile",
                    "nokia-sros",
                    "--host-fingerprint",
                    &fingerprint_host,
                    "--var-user",
                    var_u,
                    "--var-password",
                    var_p,
                ],
                &server,
                &secret,
            )
            .await;
            assert_eq!(code, ExitCode::Success, "err: {err}");
        }

        let r1_sync = server.sync_from(&id_r1, "alice").await.expect("sync r1");
        let r2_sync = server.sync_from(&id_r2, "alice").await.expect("sync r2");
        let commit_r1 = r1_sync.version.expect("version r1");
        let commit_r2 = r2_sync.version.expect("version r2");

        // Cold reopening: `by_fingerprint` and `by_device` are empty.
        // The first `models(&id_r1)` populates `by_fingerprint`, the second `models(&id_r2)`
        // takes the `by_fingerprint.get(&fp)` branch (without double locking).
        drop(server);
        let server_cold = Server::open(&config).expect("cold reopening");
        let ctx_r1 = server_cold.models(&id_r1).await.expect("models r1");
        let ctx_r2 = server_cold.models(&id_r2).await.expect("models r2");
        assert!(
            Arc::ptr_eq(&ctx_r1, &ctx_r2),
            "r1 and r2 share the same Arc<ContexteYang> instance"
        );

        // Same check, going through reconstruction from the capabilities (without .xml files).
        drop(server_cold);
        let _ = std::fs::remove_dir_all(config.data.join("schemas"));
        let server_without_xml = Server::open(&config).expect("reopening without xml");
        let ctx_caps_r1 = server_without_xml
            .models(&id_r1)
            .await
            .expect("models r1 from capabilities");
        let ctx_caps_r2 = server_without_xml
            .models(&id_r2)
            .await
            .expect("models r2 from capabilities");
        assert!(Arc::ptr_eq(&ctx_caps_r1, &ctx_caps_r2));

        // And check via `detail_commit` cold (without .xml files).
        drop(server_without_xml);
        let _ = std::fs::remove_dir_all(config.data.join("schemas"));
        let server_detail = Server::open(&config).expect("reopening for detail_commit");
        let d1 = server_detail
            .detail_commit(commit_r1)
            .await
            .expect("detail_commit r1")
            .expect("commit r1 present");
        let d2 = server_detail
            .detail_commit(commit_r2)
            .await
            .expect("detail_commit r2")
            .expect("commit r2 present");
        assert_eq!(d1.summary.number_value, commit_r1);
        assert_eq!(d2.summary.number_value, commit_r2);

        sim.stop().await;
        let _ = std::fs::remove_dir_all(root_temp);
    }

    // requirement: BRIEF-TEST-1
    #[tokio::test]
    async fn invalidation_context_if_capabilities_change_and_device_removal() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("CARGO_PKG_NAME defined by cargo");
        let secret = std::env::var(var_p).expect("CARGO_MANIFEST_DIR defined by cargo");

        let sim = start_nokia_simulator(&user, &secret).await;
        let port = sim.address().port().to_string();
        let fingerprint_host = sim.fingerprint_host_key();

        let root_temp =
            std::env::temp_dir().join(format!("nos-server-inval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_temp);
        let config = Configuration {
            data: root_temp.join("donnees"),
            cache_schemas: root_temp.join("cache-schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };

        let server = Server::open(&config).expect("server opening");
        let id_r1 = DeviceId::new("r1").expect("valid id r1");
        let eq = Device {
            id: id_r1.clone(),
            host: "127.0.0.1".to_owned(),
            port: port.parse().expect("valid port"),
            profile: "nokia-sros".to_owned(),
            identifiers: nos_devices::inventory::CredentialsSource::Environment {
                user: var_u.to_owned(),
                password: var_p.to_owned(),
            },
            fingerprint_host,
            capabilities: Vec::new(),
        };
        server.add_device(eq, "alice").await.expect("add r1");
        let ctx_initial = server
            .load_models(&id_r1, "alice")
            .await
            .expect("initial loading");
        assert!(server.schema_device_path(&id_r1).exists());

        // A new revision of `nokia-conf` is dropped into the cache and into the
        // registered capabilities of r1: the in-memory context and the `<id>.xml` file (written with the
        // old capabilities) must be invalidated in favor of the new compiled schema.
        let module_v2 = nos_testkit::sim_sros::MODULE_NOKIA_CONF_TEST
            .replace("revision 2025-10-01;", "revision 2025-11-01;");
        std::fs::write(
            config.cache_schemas.join("nokia-conf@2025-11-01.yang"),
            module_v2,
        )
        .expect("writing module nokia-conf@2025-11-01 to the cache");

        let new_caps: Vec<String> = Inventory::on(&server.store)
            .obtain(&id_r1)
            .expect("reading r1")
            .expect("r1 exists")
            .capabilities
            .into_iter()
            .map(|c| c.replace("revision=2025-10-01", "revision=2025-11-01"))
            .collect();
        Inventory::on(&server.store)
            .memorize_capabilities(&id_r1, &new_caps, "alice", now())
            .expect("storing new capabilities");

        let ctx_fresh = server
            .models(&id_r1)
            .await
            .expect("models after capability change");
        assert_ne!(
            ctx_initial.fingerprint(),
            ctx_fresh.fingerprint(),
            "the context must be rebuilt when the recorded capabilities differ from the file"
        );

        // A failed removal (unknown device) returns an error, while the
        // successful removal of r1 does delete its schema file `<id>.xml`.
        let id_unknown = DeviceId::new("inconnu").expect("valid id");
        assert!(server.remove_device(&id_unknown, "alice").await.is_err());
        assert!(server.schema_device_path(&id_r1).exists());

        server
            .remove_device(&id_r1, "alice")
            .await
            .expect("removal of r1 succeeded");
        assert!(!server.schema_device_path(&id_r1).exists());

        sim.stop().await;
        let _ = std::fs::remove_dir_all(root_temp);
    }

    // requirement: BRIEF-TEST-1
    // unrecognized spec reference (not an active citation): NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn sync_closes_unfinished_transaction_including_unchanged() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("CARGO_PKG_NAME defined by cargo");
        let password = std::env::var(var_p).expect("CARGO_MANIFEST_DIR defined by cargo");

        let sim = start_nokia_simulator(&user, &password).await;
        let port = sim.address().port().to_string();
        let fingerprint_host = sim.fingerprint_host_key();

        let root_temp =
            std::env::temp_dir().join(format!("nos-server-clot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_temp);
        let config = Configuration {
            data: root_temp.join("donnees"),
            cache_schemas: root_temp.join("cache-schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };

        let server = Server::open(&config).expect("server opening");
        let id_r1 = DeviceId::new("r1").expect("valid id r1");
        let eq = Device {
            id: id_r1.clone(),
            host: "127.0.0.1".to_owned(),
            port: port.parse().expect("valid port"),
            profile: "nokia-sros".to_owned(),
            identifiers: nos_devices::inventory::CredentialsSource::Environment {
                user: var_u.to_owned(),
                password: var_p.to_owned(),
            },
            fingerprint_host,
            capabilities: Vec::new(),
        };
        server.add_device(eq, "alice").await.expect("add r1");

        // First synchronization to establish the reference copy.
        let r1 = server
            .sync_from(&id_r1, "alice")
            .await
            .expect("first sync-from");
        assert!(!r1.unchanged);

        // An unfinished transaction is inserted into the store.
        let fp = PlanFingerprint::from_bytes([0x11; 32]);
        server
            .store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: start_message(IdTransaction::from_value(0x42), &id_r1, &fp),
                timestamp: now(),
                changes: Vec::new(),
            })
            .expect("start marker");
        assert_eq!(
            server
                .transactions_to_resolve(&id_r1)
                .await
                .expect("reading transactions")
                .len(),
            1
        );

        // Direct call to synchroniser_depuis (outside the sync-from command of WP125)
        // while the configuration on the device is unchanged.
        let r2 = server
            .sync_from(&id_r1, "alice")
            .await
            .expect("second sync-from unchanged");
        assert!(r2.unchanged);
        assert!(
            server
                .transactions_to_resolve(&id_r1)
                .await
                .expect("transactions after unchanged sync")
                .is_empty(),
            "the unfinished transaction must be closed after synchroniser_depuis, even when unchanged"
        );

        // Same check when the configuration has changed on the simulator.
        let xml_mod = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>sr-externe</name></system></configure></data>"#;
        sim.replace_config(
            Datastore::Running,
            NodeXml::parse(xml_mod).expect("modified xml"),
        );
        server
            .store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: start_message(IdTransaction::from_value(0x43), &id_r1, &fp),
                timestamp: now(),
                changes: Vec::new(),
            })
            .expect("second start marker");
        assert_eq!(
            server
                .transactions_to_resolve(&id_r1)
                .await
                .expect("reading transactions")
                .len(),
            1
        );

        let r3 = server
            .sync_from(&id_r1, "alice")
            .await
            .expect("third sync-from with change");
        assert!(!r3.unchanged);
        assert!(
            server
                .transactions_to_resolve(&id_r1)
                .await
                .expect("transactions after modified sync")
                .is_empty(),
            "the unfinished transaction must be closed after synchroniser_depuis"
        );

        sim.stop().await;
        let _ = std::fs::remove_dir_all(root_temp);
    }

    #[test]
    fn memory_annex_announced_but_absent_is_error() {
        let root = folder_test("annexe-absente");
        let store =
            Store::open(&root.join("store.redb"), StoreOptions::default()).expect("store created");
        let error = read_mandatory_annex(&store, "service_memoire/module:service[name='x']")
            .expect_err("missing annex refused");
        assert!(
            error
                .to_string()
                .contains("memory annex listed but missing")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn point_instance_resolves_two_points_with_same_key() {
        let yang_ncs = r#"module tailf-ncs { yang-version 1.1; namespace "http://tail-f.com/yang/ncs"; prefix ncs; extension servicepoint { argument name; } }"#;
        let yang_a = r#"module service-a { yang-version 1.1; namespace "urn:service:a"; prefix a; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint "pointA"; leaf name { type string; } } }"#;
        let yang_b = r#"module service-b { yang-version 1.1; namespace "urn:service:b"; prefix b; import tailf-ncs { prefix ncs; } list vpn { key name; ncs:servicepoint "pointB"; leaf name { type string; } } }"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang_ncs, nos_yang::context::FormatSource::Yang)
                .and_then(|builder| {
                    builder.add_module_text(yang_a, nos_yang::context::FormatSource::Yang)
                })
                .and_then(|builder| {
                    builder.add_module_text(yang_b, nos_yang::context::FormatSource::Yang)
                })
                .and_then(ContextBuilder::compile)
                .expect("compiled schema of both points"),
        );
        let folder = folder_test("points-meme-cle");
        let configuration = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("cache"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Server::open(&configuration).expect("server opened");
        server
            .schemas_services
            .by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("schema-test".to_owned(), schema);
        let path = nos_data::path::DataPath::parse("/service-b:vpn[name='vpn1']")
            .expect("point B path parsed");
        let instance = IdInstance::from_path(&path);
        assert_eq!(server.point_instance(&instance).as_deref(), Some("pointB"));
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn key_service_compare_all_keys_in_their_order() {
        let path = nos_data::path::DataPath::parse("/service-a:vpn[first='alpha'][second='beta']")
            .expect("multi-key path parsed");
        assert!(instance_key_matches(&path, "alpha,beta"));
        assert!(!instance_key_matches(&path, "beta,alpha"));
        assert!(!instance_key_matches(&path, "alpha"));
        let comma_path =
            nos_data::path::DataPath::parse("/service-a:vpn[first='alpha,beta'][second='gamma']")
                .expect("path with value containing a comma parsed");
        assert!(!instance_key_matches(&comma_path, "alpha,beta,gamma"));
    }

    #[tokio::test]
    async fn two_concurrent_modifications_of_same_instance_are_serialized() {
        let folder = folder_test("verrou-service-concurrent");
        let configuration = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("cache"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            transactions: crate::config::ServerSettings {
                lock_timeout: std::time::Duration::from_millis(2),
                ..Default::default()
            },
            ..Configuration::default()
        };
        let server = Server::open(&configuration).expect("server opened");
        let keys = vec!["service:pointA/service-a:vpn[name='vpn1']".to_owned()];
        let guard = server
            .lock_instances(&keys)
            .await
            .expect("first lock obtained");
        let second = server.lock_instances(&keys).await;
        assert!(second.is_err(), "the second concurrent change must fail");
        drop(guard);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn reading_template_is_bounded_and_refuses_symbolic_links() {
        let root = folder_test("fichier-borne");
        let normal = root.join("normal.xml");
        std::fs::write(&normal, "<template/>").expect("template written");
        assert_eq!(
            read_service_file(&normal, true).as_deref(),
            Ok("<template/>")
        );
        let too_big = root.join("trop-grand.xml");
        std::fs::write(&too_big, vec![b'x'; SERVICE_FILE_LIMIT as usize + 1])
            .expect("test file written");
        assert!(read_service_file(&too_big, true).is_err());
        #[cfg(unix)]
        {
            let link = root.join("lien.yaml");
            std::os::unix::fs::symlink(&normal, &link).expect("test link created");
            assert!(read_service_file(&link, true).is_err());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn memory_corrupted_does_not_prevent_opening_but_fails_service_loading() {
        let folder = folder_test("memoire-lazy-corrompue");
        let configuration = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("cache"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        {
            let server = Server::open(&configuration).expect("opening without reading the memory");
            server
                .store
                .validate_commit(NewCommit {
                    author: "test".to_owned(),
                    message: "corrupt test annex".to_owned(),
                    timestamp: now(),
                    changes: vec![nos_store::engine::DeviceChange::Annex {
                        key: format!("{MEMORY_ANNEX_PREFIX}/fixture:service[name='x']"),
                        bytes: Some(vec![0, 1, 2]),
                    }],
                })
                .expect("corrupt annex recorded");
        }
        let server = Server::open(&configuration).expect("J1/J2 does not read the service memory");
        assert!(
            server
                .memory_services
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none()
        );
        let error = server
            .do_load()
            .await
            .expect_err("service loading refuses the corruption");
        assert!(matches!(
            error,
            nos_services::errors::ServiceError::CorruptedMemory { .. }
        ));
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn schemas_of_all_devices_ordered_and_visible() {
        let schemas = SchemaServices::default();
        let schema = Arc::new(
            ContextBuilder::new()
                .compile()
                .expect("empty compiled schema"),
        );
        {
            let mut by_device = schemas
                .by_device
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            by_device.insert("r-b".to_owned(), Arc::clone(&schema));
            by_device.insert("r-a".to_owned(), schema);
        }
        schemas
            .profiles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend([
                (String::from("r-a"), String::from("même-profil")),
                (String::from("r-b"), String::from("même-profil")),
            ]);
        schemas
            .by_package
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                "paquet-schema".to_owned(),
                Arc::new(
                    ContextBuilder::new()
                        .compile()
                        .expect("compiled package schema"),
                ),
            );
        assert_eq!(schemas.devices(), vec!["r-a", "r-b"]);
        assert_eq!(schemas.profile("r-a").as_deref(), Some("même-profil"));
        assert_eq!(schemas.profile("r-b").as_deref(), Some("même-profil"));
    }

    /// WP423 regression (4th and 5th passes): concurrency on the shared candidate, `persist`,
    /// server shutdown. The tests go through the `Core` trait, as the gates do.
    mod regression_j4 {
        use super::*;
        use nos_data::path::DataPath;
        use nos_north::tls::{
            ConfirmedNorthbound, Core, Datastore, Identity, Listener, Method, NorthCommitOptions,
            NorthboundModification, ReadVersion,
        };

        const MODULE_TWO_LEAVES: &str = r#"module nokia-conf {
            yang-version 1.1;
            namespace "urn:nokia.com:sros:ns:yang:sr:conf";
            prefix conf;
            revision 2025-10-01;
            container configure {
                container system {
                    leaf name { type string; }
                    leaf contact { type string; }
                }
            }
        }"#;

        struct PostJ4 {
            folder: PathBuf,
            configuration: Configuration,
            server: Arc<Server>,
            core: Arc<ServerCore>,
            simulators: Vec<nos_testkit::sim_netconf::SimulatorHandle>,
            ids: Vec<DeviceId>,
        }

        /// Starts a server on a temporary directory with `count` local simulated devices
        /// (`r1`, `r2`…) already synchronized; each one has `name = device_ref-<n>-initial` and
        /// `contact = contact-initial`.
        async fn mount_post_j4(name: &str, count: usize) -> PostJ4 {
            let var_u = "CARGO_PKG_NAME";
            let var_p = "CARGO_MANIFEST_DIR";
            let user = std::env::var(var_u).expect("test variable defined");
            let secret = std::env::var(var_p).expect("test secret defined");
            let folder = folder_test(name);
            let configuration = Configuration {
                data: folder.join("donnees"),
                cache_schemas: folder.join("cache-schemas"),
                profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
                ..Configuration::default()
            };
            let server = Arc::new(Server::open(&configuration).expect("test server opened"));
            let mut simulators = Vec::new();
            let mut ids = Vec::new();
            for rank in 1..=count {
                let mut config_sim = ConfigSimulator::new_j2(
                    &format!("sim-wp423-{rank}"),
                    Authentication::Password {
                        user: user.clone(),
                        password: secret.clone(),
                    },
                );
                config_sim.capabilities_additional = vec![
                    "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01"
                        .to_owned(),
                ];
                config_sim.modules = vec![ModuleYang {
                    name: "nokia-conf".to_owned(),
                    revision: "2025-10-01".to_owned(),
                    namespace_names: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
                    text: MODULE_TWO_LEAVES.to_owned(),
                }];
                let xml_init = format!(
                    r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>equip-{rank}-initial</name><contact>contact-initial</contact></system></configure></data>"#
                );
                config_sim.config_initial = Some(Arc::new(
                    NodeXml::parse(&xml_init).expect("valid initial xml"),
                ));
                let simulator = Simulator::start(config_sim)
                    .await
                    .expect("simulator started");
                let identifier = format!("r{rank}");
                let port = simulator.address().port().to_string();
                let fingerprint = simulator.fingerprint_host_key();
                let (code, _, error) = execute_without_secret(
                    &[
                        "device",
                        &identifier,
                        "add",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        &port,
                        "--profile",
                        "nokia-sros",
                        "--host-fingerprint",
                        &fingerprint,
                        "--var-user",
                        var_u,
                        "--var-password",
                        var_p,
                    ],
                    &server,
                    &secret,
                )
                .await;
                assert_eq!(code, ExitCode::Success, "{error}");
                let (code, _, error) =
                    execute_without_secret(&["device", &identifier, "sync-from"], &server, &secret)
                        .await;
                assert_eq!(code, ExitCode::Success, "{error}");
                ids.push(DeviceId::new(&identifier).expect("valid identifier"));
                simulators.push(simulator);
            }
            let schema_server = Arc::new(
                ContextBuilder::new()
                    .add_module_text(MODULE_TWO_LEAVES, nos_yang::context::FormatSource::Yang)
                    .expect("module added")
                    .compile()
                    .expect("compiled server schema"),
            );
            let core = Arc::new(ServerCore::new(Arc::clone(&server), schema_server));
            PostJ4 {
                folder,
                configuration,
                server,
                core,
                simulators,
                ids,
            }
        }

        fn identity_test(session: u32) -> Identity {
            Identity::new_value(
                "porte-test",
                Method::Password,
                "127.0.0.1".parse().expect("valid IP"),
                Listener::Netconf,
            )
            .with_session(session)
        }

        fn leaf_path(leaf: &str) -> DataPath {
            DataPath::parse(&format!("/nokia-conf:configure/system/{leaf}"))
                .expect("valid leaf path")
        }

        fn value_of(tree: &DataTree, leaf: &str) -> Option<String> {
            tree.obtain(&leaf_path(leaf))
                .and_then(|node| node.value())
                .map(nos_data::value::DataValue::canonical_form)
        }

        async fn running(server: &Server, id: &DeviceId, leaf: &str) -> Option<String> {
            let tree = server
                .read_config(id, None)
                .await
                .expect("running read")
                .expect("running present");
            value_of(&tree, leaf)
        }

        async fn candidate(core: &ServerCore, id: &DeviceId, leaf: &str) -> Option<String> {
            let tree = Core::read_config(
                core,
                &identity_test(900),
                Datastore::Candidate,
                &nos_north::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path: DataPath::root(),
                },
                ReadVersion::Current,
            )
            .await
            .expect("candidate read")
            .expect("candidate present");
            value_of(&tree, leaf)
        }

        fn candidate_empty(core: &ServerCore) -> bool {
            core.candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        }

        /// Edit of `candidate` (merge) of a single leaf.
        async fn edition(
            server: &Server,
            id: &DeviceId,
            leaf: &str,
            value: &str,
        ) -> NorthboundModification {
            let schema = server.models(id).await.expect("device schema");
            let xml = format!(
                r#"<configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><{leaf}>{value}</{leaf}></system></configure>"#
            );
            let edition = nos_data::codec_xml::decoder_edition_xml(
                &schema,
                xml.as_bytes(),
                &nos_data::codec_xml::DecodingOptions::default(),
            )
            .expect("edit decoded");
            NorthboundModification {
                device: Some(id.clone()),
                target: ModificationTarget::Edition(edition),
            }
        }

        /// Direct write to `running`: the desired tree is the modified current copy.
        async fn desired(
            server: &Server,
            id: &DeviceId,
            leaf: &str,
            value: &str,
        ) -> NorthboundModification {
            let mut tree = server
                .read_config(id, None)
                .await
                .expect("running read")
                .expect("running present");
            tree.define_text(&leaf_path(leaf), value)
                .expect("valid value");
            NorthboundModification {
                device: Some(id.clone()),
                target: ModificationTarget::Wanted(tree),
            }
        }

        fn is_candidate_expired(error: &NorthError) -> bool {
            matches!(
                error,
                NorthError::Protocol { app_tag: Some(tag), label, .. }
                    if tag == "candidate-perime"
                        && *label == nos_north::errors::ErrorLabel::OperationFailed
            )
        }

        fn end(post: PostJ4) {
            let PostJ4 {
                folder,
                server,
                core,
                simulators,
                ..
            } = post;
            drop(core);
            drop(server);
            drop(simulators);
            let _ = std::fs::remove_dir_all(folder);
        }

        // requirement: RFC6241-8.3.1-MUST-1
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn two_modify_candidate_concurrent_keep_both_modifications() {
            let post = mount_post_j4("wp423-modif-concurrentes", 1).await;
            let id = post.ids[0].clone();
            for turn in 0..40 {
                Core::cancel_candidate(&*post.core, &identity_test(1))
                    .await
                    .expect("candidate reset");
                let name = edition(&post.server, &id, "name", &format!("nom-{turn}")).await;
                let contact =
                    edition(&post.server, &id, "contact", &format!("contact-{turn}")).await;
                let (c1, c2) = (Arc::clone(&post.core), Arc::clone(&post.core));
                let (a, b) = tokio::join!(
                    tokio::spawn(async move {
                        Core::modify_candidate(&*c1, &identity_test(1), vec![name]).await
                    }),
                    tokio::spawn(async move {
                        Core::modify_candidate(&*c2, &identity_test(2), vec![contact]).await
                    }),
                );
                a.expect("task 1 finished").expect("name change");
                b.expect("task 2 finished").expect("contact change");
                assert_eq!(
                    candidate(&post.core, &id, "name").await,
                    Some(format!("nom-{turn}")),
                    "turn {turn} : the change to `name` is lost"
                );
                assert_eq!(
                    candidate(&post.core, &id, "contact").await,
                    Some(format!("contact-{turn}")),
                    "turn {turn} : the change to `contact` is lost"
                );
            }
            end(post);
        }

        // requirement: RFC6241-8.3.1-MUST-1
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn commit_candidate_and_cancel_candidate_do_not_resurrect_any_entry() {
            let post = mount_post_j4("wp423-commit-annuler", 1).await;
            let id = post.ids[0].clone();
            let session = identity_test(1);
            let mut expected = "equip-1-initial".to_owned();

            // Abort then commit of an already-prepared plan: refused, running intact.
            let modification = edition(&post.server, &id, "name", "abandonne").await;
            Core::modify_candidate(&*post.core, &session, vec![modification])
                .await
                .expect("candidate modified");
            let plan = Core::prepare_candidate_plan(&*post.core, &session)
                .await
                .expect("plan de candidate");
            Core::cancel_candidate(&*post.core, &session)
                .await
                .expect("candidate cancelled");
            let error = Core::apply_plan(
                &*post.core,
                &session,
                &plan,
                &NorthCommitOptions::new_items("netconf commit"),
            )
            .await
            .expect_err("a plan from a cancelled candidate cannot be published");
            assert!(is_candidate_expired(&error), "{error:?}");
            assert_eq!(
                running(&post.server, &id, "name").await,
                Some(expected.clone())
            );
            assert!(candidate_empty(&post.core), "no entry resurrected");

            // Simultaneous commit and abort: one then the other, never a mix.
            for turn in 0..15 {
                let value = format!("tour-{turn}");
                let modification = edition(&post.server, &id, "name", &value).await;
                Core::modify_candidate(&*post.core, &session, vec![modification])
                    .await
                    .expect("candidate modified");
                let plan = Core::prepare_candidate_plan(&*post.core, &session)
                    .await
                    .expect("plan de candidate");
                let (c1, c2) = (Arc::clone(&post.core), Arc::clone(&post.core));
                let (commit, cancellation) = tokio::join!(
                    tokio::spawn(async move {
                        Core::apply_plan(
                            &*c1,
                            &identity_test(1),
                            &plan,
                            &NorthCommitOptions::new_items("netconf commit"),
                        )
                        .await
                    }),
                    tokio::spawn(
                        async move { Core::cancel_candidate(&*c2, &identity_test(2)).await }
                    ),
                );
                cancellation
                    .expect("cancellation task finished")
                    .expect("cancellation");
                match commit.expect("commit task finished") {
                    Ok(_) => expected = value,
                    Err(error) => assert!(
                        is_candidate_expired(&error),
                        "turn {turn} : unexpected refusal {error:?}"
                    ),
                }
                assert!(
                    candidate_empty(&post.core),
                    "turn {turn} : a candidate entry is resurrected"
                );
                assert_eq!(
                    running(&post.server, &id, "name").await,
                    Some(expected.clone()),
                    "turn {turn} : running must reflect the outcome of the commit"
                );
                assert_eq!(
                    candidate(&post.core, &id, "name").await,
                    Some(expected.clone()),
                    "turn {turn} : the re-read candidate must equal running"
                );
                Core::cancel_candidate(&*post.core, &session)
                    .await
                    .expect("re-read candidate reset");
            }
            end(post);
        }

        // requirement: RFC6241-8.3.1-MUST-1
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn two_commits_of_candidate_on_same_base_only_one_succeeds() {
            let post = mount_post_j4("wp423-commits-simultanes", 1).await;
            let id = post.ids[0].clone();
            let session = identity_test(1);
            for (variant, deux_plans) in [("meme-plan", false), ("deux-plans", true)] {
                let value = format!("valeur-{variant}");
                let modification = edition(&post.server, &id, "name", &value).await;
                Core::modify_candidate(&*post.core, &session, vec![modification])
                    .await
                    .expect("candidate modified");
                let plan_a = Core::prepare_candidate_plan(&*post.core, &session)
                    .await
                    .expect("first plan");
                let plan_b = if deux_plans {
                    Core::prepare_candidate_plan(&*post.core, &session)
                        .await
                        .expect("second plan")
                } else {
                    plan_a.clone()
                };
                let prior = post
                    .server
                    .log(Some(&id))
                    .await
                    .expect("journal read")
                    .iter()
                    .filter(|commit| commit.message.starts_with("netconf commit"))
                    .count();
                let (c1, c2) = (Arc::clone(&post.core), Arc::clone(&post.core));
                let (a, b) = tokio::join!(
                    tokio::spawn(async move {
                        Core::apply_plan(
                            &*c1,
                            &identity_test(1),
                            &plan_a,
                            &NorthCommitOptions::new_items("netconf commit"),
                        )
                        .await
                    }),
                    tokio::spawn(async move {
                        Core::apply_plan(
                            &*c2,
                            &identity_test(2),
                            &plan_b,
                            &NorthCommitOptions::new_items("netconf commit"),
                        )
                        .await
                    }),
                );
                let results = [a.expect("task A finished"), b.expect("task B finished")];
                let succeeded_all = results.iter().filter(|r| r.is_ok()).count();
                let expired_entries = results
                    .iter()
                    .filter(|r| r.as_ref().err().is_some_and(is_candidate_expired))
                    .count();
                assert_eq!(
                    (succeeded_all, expired_entries),
                    (1, 1),
                    "{variant} : one commit succeeds, the other is a stale candidate : {results:?}"
                );
                let after = post
                    .server
                    .log(Some(&id))
                    .await
                    .expect("journal read")
                    .iter()
                    .filter(|commit| commit.message.starts_with("netconf commit"))
                    .count();
                assert_eq!(after, prior + 1, "{variant} : only one commit written");
                assert_eq!(running(&post.server, &id, "name").await, Some(value));
                Core::cancel_candidate(&*post.core, &session)
                    .await
                    .expect("candidate reset");
            }
            end(post);
        }

        // requirement: RFC6241-8.3.1-MUST-1
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn candidate_on_two_devices_plan_and_commit_cover_both() {
            let post = mount_post_j4("wp423-deux-equipements", 2).await;
            let (r1, r2) = (post.ids[0].clone(), post.ids[1].clone());
            let session = identity_test(1);

            // r1 is in the candidate but unchanged; only r2 differs: the plan is not empty.
            let unchanged = edition(&post.server, &r1, "name", "equip-1-initial").await;
            let change = edition(&post.server, &r2, "contact", "contact-r2").await;
            Core::modify_candidate(&*post.core, &session, vec![unchanged, change])
                .await
                .expect("candidate modified");
            let plan = Core::prepare_candidate_plan(&*post.core, &session)
                .await
                .expect("plan de candidate");
            assert_eq!(plan.devices, vec![r1.clone(), r2.clone()]);
            assert!(!plan.empty, "the difference of r2 must not be hidden by r1");
            let mut has_blank = NorthCommitOptions::new_items("netconf commit");
            has_blank.without_effect = true;
            let outcome = Core::apply_plan(&*post.core, &session, &plan, &has_blank)
                .await
                .expect("dry commit");
            let text = outcome.plan_text.expect("plan text");
            assert!(
                text.contains("contact-r2"),
                "the dry plan must describe r2 : {text}"
            );
            assert_eq!(
                running(&post.server, &r2, "contact").await.as_deref(),
                Some("contact-initial")
            );

            // Both modified devices: the commit changes both.
            let modification_r1 = edition(&post.server, &r1, "contact", "contact-r1").await;
            Core::modify_candidate(&*post.core, &session, vec![modification_r1])
                .await
                .expect("r1 modified");
            let plan = Core::prepare_candidate_plan(&*post.core, &session)
                .await
                .expect("plan de candidate");
            assert_eq!(plan.devices, vec![r1.clone(), r2.clone()]);
            assert!(!plan.empty);
            Core::apply_plan(
                &*post.core,
                &session,
                &plan,
                &NorthCommitOptions::new_items("netconf commit"),
            )
            .await
            .expect("commit of the candidate");
            assert_eq!(
                running(&post.server, &r1, "contact").await.as_deref(),
                Some("contact-r1")
            );
            assert_eq!(
                running(&post.server, &r2, "contact").await.as_deref(),
                Some("contact-r2")
            );
            assert!(candidate_empty(&post.core));
            end(post);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn direct_edit_of_two_devices_is_planned_and_applied_as_one_transaction() {
            let post = mount_post_j4("revue-multi-equipements", 2).await;
            let (a, b) = (post.ids[0].clone(), post.ids[1].clone());
            let core = &*post.core;
            let session = identity_test(41);
            let plan = Core::prepare_plan(
                core,
                &session,
                vec![
                    desired(&post.server, &b, "name", "multi-b").await,
                    desired(&post.server, &a, "name", "multi-a").await,
                ],
            )
            .await
            .expect("one plan for two devices");
            assert_eq!(plan.devices.len(), 2);
            assert!(!plan.empty);
            let applied = Core::apply_plan(
                core,
                &session,
                &plan,
                &NorthCommitOptions::new_items("restconf PATCH"),
            )
            .await
            .expect("one transaction over both devices");
            assert!(applied.version.is_some());
            assert_eq!(
                running(&post.server, &a, "name").await.as_deref(),
                Some("multi-a")
            );
            assert_eq!(
                running(&post.server, &b, "name").await.as_deref(),
                Some("multi-b")
            );
            // The plan is spent: applying it again is refused instead of touching one device only.
            assert!(
                Core::apply_plan(
                    core,
                    &session,
                    &plan,
                    &NorthCommitOptions::new_items("restconf PATCH")
                )
                .await
                .is_err()
            );
            // Two edits of one device, or a server-tree edit, cannot be combined.
            let twice = Core::prepare_plan(
                core,
                &session,
                vec![
                    desired(&post.server, &a, "name", "x").await,
                    desired(&post.server, &a, "contact", "y").await,
                ],
            )
            .await;
            assert!(matches!(twice, Err(NorthError::Usage { .. })));
            let mut server_edit = desired(&post.server, &a, "name", "z").await;
            server_edit.device = None;
            let mixed = Core::prepare_plan(
                core,
                &session,
                vec![desired(&post.server, &b, "name", "z").await, server_edit],
            )
            .await;
            assert!(matches!(mixed, Err(NorthError::Usage { .. })));
            end(post);
        }

        // requirement: RFC6241-8.4.1-MUST-5
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn session_end_keeps_confirmed_commit_with_persist_and_cancels_without() {
            let post = mount_post_j4("wp423-persist", 1).await;
            let id = post.ids[0].clone();
            let core = &*post.core;

            // With `persist`: ending the session does not cancel it.
            let session = identity_test(31);
            let plan = Core::prepare_plan(
                core,
                &session,
                vec![desired(&post.server, &id, "name", "avec-persist").await],
            )
            .await
            .expect("plan prepared");
            let mut options = NorthCommitOptions::new_items("netconf commit");
            options.confirmed = Some(ConfirmedNorthbound {
                timeout: std::time::Duration::from_secs(300),
                persist: Some("jeton-wp423".to_owned()),
            });
            Core::apply_plan(core, &session, &plan, &options)
                .await
                .expect("confirmed commit with persist");
            Core::session_terminated(core, 31)
                .await
                .expect("end of session");
            let state = Core::confirmation_state(core)
                .await
                .expect("state read")
                .expect("the confirmed commit with persist survives its session");
            assert_eq!(state.persist.as_deref(), Some("jeton-wp423"));
            // The local copy only advances on confirmation.
            assert_eq!(
                running(&post.server, &id, "name").await.as_deref(),
                Some("equip-1-initial")
            );
            Core::confirm(core, &identity_test(32), state.persist.as_deref())
                .await
                .expect("confirmation from another session");
            assert_eq!(
                running(&post.server, &id, "name").await.as_deref(),
                Some("avec-persist")
            );
            assert!(
                Core::confirmation_state(core)
                    .await
                    .expect("state read")
                    .is_none()
            );

            // Without `persist`: ending the session cancels it and running rolls back.
            let session = identity_test(33);
            let plan = Core::prepare_plan(
                core,
                &session,
                vec![desired(&post.server, &id, "name", "sans-persist").await],
            )
            .await
            .expect("plan prepared");
            let mut options = NorthCommitOptions::new_items("netconf commit");
            options.confirmed = Some(ConfirmedNorthbound {
                timeout: std::time::Duration::from_secs(300),
                persist: None,
            });
            Core::apply_plan(core, &session, &plan, &options)
                .await
                .expect("confirmed commit without persist");
            assert!(
                Core::confirmation_state(core)
                    .await
                    .expect("state read")
                    .is_some()
            );
            Core::session_terminated(core, 33)
                .await
                .expect("end of session");
            assert!(
                Core::confirmation_state(core)
                    .await
                    .expect("state read")
                    .is_none(),
                "without persist, the end of session cancels the confirmed commit"
            );
            assert_eq!(
                running(&post.server, &id, "name").await.as_deref(),
                Some("avec-persist")
            );
            end(post);
        }

        // requirement: RFC6241-8.4.1-MUST-5
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn stop_server_neither_confirmed_nor_cancelled_then_resumption_processed_it() {
            let post = mount_post_j4("wp423-arret", 1).await;
            let id = post.ids[0].clone();
            let session = identity_test(41);
            let plan = Core::prepare_plan(
                &*post.core,
                &session,
                vec![desired(&post.server, &id, "name", "en-attente-arret").await],
            )
            .await
            .expect("plan prepared");
            let mut options = NorthCommitOptions::new_items("netconf commit");
            options.confirmed = Some(ConfirmedNorthbound {
                timeout: std::time::Duration::from_secs(300),
                persist: None,
            });
            let outcome = Core::apply_plan(&*post.core, &session, &plan, &options)
                .await
                .expect("confirmed commit without persist");

            // Shutdown path of `serve_j4`: `mark_stop`, then closing the sessions.
            post.core.mark_stop();
            Core::session_terminated(&*post.core, 41)
                .await
                .expect("session closed at shutdown");
            let state = Core::confirmation_state(&*post.core)
                .await
                .expect("state read")
                .expect("shutdown must not cancel the confirmed commit");
            let token = state.persist.clone().expect("token present");
            let in_progress = post
                .server
                .transaction_states()
                .await
                .expect("transactions read");
            assert!(
                in_progress.iter().any(|t| t.brand.id == outcome.transaction
                    && t.state == nos_txn::confirmed::ConfirmationState::Waiting),
                "still pending in the store : {in_progress:?}"
            );

            // Restart: recovery sees the pending, not-yet-due wait and leaves it; once
            // the deadline has passed, it resolves it by a rollback to the copy.
            let PostJ4 {
                folder,
                configuration,
                server,
                core,
                simulators,
                ..
            } = post;
            drop(core);
            drop(server);
            let resumed = Arc::new(Server::open(&configuration).expect("server restarted"));
            let report = resumed
                .resume_at_startup()
                .await
                .expect("resumption at startup");
            assert!(
                report.waiting.contains(&outcome.transaction),
                "resumption must recognize the pending wait not yet due : {report:?}"
            );
            assert!(report.transactions.is_empty(), "nothing is yet to resolve");
            let deadline_past = nos_txn::confirmed::MarkWait {
                id: outcome.transaction,
                until: Timestamp(1),
                token,
                devices: vec![id.clone()],
                message: "server shutdown".to_owned(),
            };
            resumed
                .store
                .validate_commit(NewCommit {
                    author: "porte-test".to_owned(),
                    message: nos_txn::confirmed::wait_message(&deadline_past),
                    timestamp: now(),
                    changes: Vec::new(),
                })
                .expect("past deadline persisted");
            let report = resumed
                .resume_at_startup()
                .await
                .expect("resumption after deadline");
            assert!(
                report
                    .transactions
                    .iter()
                    .any(|t| t.id == outcome.transaction
                        && t.devices.iter().any(|(device, issue)| {
                            device == &id
                                && matches!(
                                    issue,
                                    nos_txn::transaction::IssueResumption::WasCancelled
                                        | nos_txn::transaction::IssueResumption::Restored
                                        | nos_txn::transaction::IssueResumption::AlreadyCopied
                                )
                        })),
                "the next startup's resumption must process the commit : {report:?}"
            );
            assert_eq!(
                running(&resumed, &id, "name").await.as_deref(),
                Some("equip-1-initial")
            );
            drop(resumed);
            drop(simulators);
            let _ = std::fs::remove_dir_all(folder);
        }
    }

    fn identity_cli_test(name: &str) -> nos_north::tls::Identity {
        nos_north::tls::Identity::new_value(
            name,
            nos_north::tls::Method::Password,
            std::net::IpAddr::from([127, 0, 0, 1]),
            nos_north::tls::Listener::Cli,
        )
    }

    fn cli_test_record(
        name: &str,
        port: u16,
        user: &str,
        password: &str,
    ) -> nos_north::tls::DeviceRequest {
        nos_north::tls::DeviceRequest::Declare(nos_north::tls::NorthDeviceRecord {
            id: DeviceId::new(name).expect("valid name"),
            address: Some("127.0.0.1".to_owned()),
            port: Some(port),
            profile: Some("nokia-sros".to_owned()),
            identifiers: Some((user.to_owned(), password.to_owned())),
        })
    }

    // requirement: NSO-DEVICE-SCHEMAS-08
    // requirement: NSO-DEVICE-HOSTKEY-01
    // requirement: BRIEF-SEC-5
    #[tokio::test]
    async fn devices_cli_declare_keys_sync_check_compare_then_remove() {
        use nos_north::tls::{Core, DeviceRequest};
        let var_user = "CARGO_PKG_NAME";
        let var_password = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_user).expect("test variable defined");
        let secret = std::env::var(var_password).expect("test secret defined");
        let simulator = start_nokia_simulator_j2(&user, &secret).await;
        let port = simulator.address().port();
        let folder = folder_test("equipements-cli");
        let configuration = Configuration {
            data: folder.join("donnees"),
            cache_schemas: folder.join("cache-schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Arc::new(Server::open(&configuration).expect("test server opened"));
        let schema_server = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    nos_testkit::sim_sros::MODULE_NOKIA_CONF_TEST,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module added")
                .compile()
                .expect("compiled schema"),
        );
        let core = ServerCore::new(Arc::clone(&server), schema_server);
        let alice = identity_cli_test("alice");
        let id = DeviceId::new("sros1").expect("valid name");

        let addition = core
            .manage_device(
                &alice,
                cli_test_record("sros1", port, var_user, var_password),
            )
            .await
            .expect("device added");
        assert!(
            addition.succeeded && addition.text.contains("sros1: added"),
            "{addition:?}"
        );

        // An incomplete record for a new device is refused.
        let incomplete = core
            .manage_device(
                &alice,
                DeviceRequest::Declare(nos_north::tls::NorthDeviceRecord {
                    id: DeviceId::new("sros2").expect("valid name"),
                    address: Some("127.0.0.1".to_owned()),
                    port: None,
                    profile: None,
                    identifiers: None,
                }),
            )
            .await;
        assert!(incomplete.is_err(), "incomplete record refused");

        // `show devices list`: nothing is known before the first synchronization.
        let rows = core.list_inventory(&alice).await.expect("inventory listed");
        assert_eq!(rows[0].sync.as_deref(), Some("unknown"), "{rows:?}");

        // Before the host key is fetched, the connection is refused.
        let prior = core
            .manage_device(&alice, DeviceRequest::SyncFrom(id.clone()))
            .await
            .expect("result returned");
        assert!(!prior.succeeded, "host key missing : {prior:?}");

        let keys = core
            .manage_device(&alice, DeviceRequest::RecoverHostKeys(id.clone()))
            .await
            .expect("host key read");
        assert!(
            keys.text.contains(&simulator.fingerprint_host_key()),
            "simulator fingerprint : {keys:?}"
        );
        let record = Inventory::on(&server.store)
            .obtain(&id)
            .expect("record read")
            .expect("record present");
        assert_eq!(record.fingerprint_host, simulator.fingerprint_host_key());
        let still = core
            .manage_device(&alice, DeviceRequest::RecoverHostKeys(id.clone()))
            .await
            .expect("host key re-read");
        assert!(still.text.contains("unchanged"), "{still:?}");

        let sync = core
            .manage_device(&alice, DeviceRequest::SyncFrom(id.clone()))
            .await
            .expect("sync-from");
        assert!(
            sync.succeeded && sync.text.contains("synchronized"),
            "{sync:?}"
        );
        // The SYNC column shows the real state and the time of the last sync-from.
        let rows = core.list_inventory(&alice).await.expect("inventory listed");
        assert!(
            rows[0]
                .sync
                .as_deref()
                .is_some_and(|text| text.starts_with("in-sync (") && text.ends_with("Z)")),
            "{rows:?}"
        );
        let models = core
            .manage_device(&alice, DeviceRequest::LoadModels(id.clone()))
            .await
            .expect("load-models");
        assert!(models.succeeded, "{models:?}");
        let check = core
            .manage_device(&alice, DeviceRequest::CheckSync(id.clone()))
            .await
            .expect("check-sync");
        assert!(check.succeeded, "{check:?}");
        let drifts = core
            .manage_device(&alice, DeviceRequest::CompareConfig(id.clone()))
            .await
            .expect("compare-config");
        assert!(drifts.succeeded, "{drifts:?}");
        for text in [&addition.text, &keys.text, &sync.text, &check.text] {
            assert!(!text.contains(&secret), "no secret in the outputs");
        }

        // Inventory commits carry the CLI user as author.
        let log = Engine::log(&*server, Some(&id)).await.expect("journal");
        assert!(
            log.iter().any(|c| c.author == "alice"),
            "auteur alice : {log:?}"
        );

        // Partial modification then removal.
        let modification = core
            .manage_device(
                &alice,
                DeviceRequest::Declare(nos_north::tls::NorthDeviceRecord {
                    id: id.clone(),
                    address: None,
                    port: Some(port),
                    profile: None,
                    identifiers: None,
                }),
            )
            .await
            .expect("modification");
        assert!(modification.text.contains("unchanged"), "{modification:?}");
        let removal = core
            .manage_device(&alice, DeviceRequest::Remove(id.clone()))
            .await
            .expect("removal");
        assert!(removal.text.contains("sros1 : removed"), "{removal:?}");
        assert!(
            Inventory::on(&server.store)
                .obtain(&id)
                .expect("record read")
                .is_none()
        );
        drop(core);
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: NSO-OPS-NACM-03
    // requirement: NSO-OPS-NACM-12
    #[tokio::test]
    async fn equipment_nacm_denies_before_store_and_counts_cli_refusal() {
        use nos_north::tls::{Core, DeviceRequest};

        let folder = folder_test("nacm-equipements-assemblage");
        let configuration = Configuration {
            data: folder.join("donnees"),
            cache_schemas: folder.join("cache-schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Arc::new(Server::open(&configuration).expect("server opened"));
        let schema = Arc::new(ContextBuilder::new().compile().expect("empty schema"));
        let policy: yaml_serde::Value = yaml_serde::from_str(
            "cmd_exec_default: permit\ngroups: {lecteurs: [bob]}\nrules: [{name: deny-sync, groups: [lecteurs], command: [devices, device, '*', sync-from], access: exec, action: deny}]\n",
        )
        .expect("valid policy YAML");
        let nacm =
            crate::nacm_equipements::NacmEquipements::from_yaml(&policy).expect("compiled policy");
        let core = ServerCore::new(Arc::clone(&server), schema).avec_nacm_equipements(nacm);
        let id = DeviceId::new("absent").expect("valid identifier");

        let metrics = folder.join("metriques.prom");
        crate::observability::write_metrics(&metrics).expect("initial metrics written");
        let prior = std::fs::read_to_string(&metrics).expect("metrics read");
        let valeur_avant = cli_nacm_counter(&prior);

        let outcome = core
            .manage_device(
                &identity_cli_test("bob"),
                DeviceRequest::SyncFrom(id.clone()),
            )
            .await;
        assert!(matches!(
            outcome,
            Err(NorthError::Protocol {
                label: nos_north::errors::ErrorLabel::AccessDenied,
                ..
            })
        ));
        assert!(
            Inventory::on(&server.store)
                .obtain(&id)
                .expect("reading the inventory")
                .is_none()
        );
        assert!(
            Engine::list_devices(&*server)
                .await
                .expect("inventory listed")
                .is_empty()
        );

        let authorized = core
            .manage_device(&identity_cli_test("alice"), DeviceRequest::SyncFrom(id))
            .await;
        assert!(!matches!(
            authorized,
            Err(NorthError::Protocol {
                label: nos_north::errors::ErrorLabel::AccessDenied,
                ..
            })
        ));

        crate::observability::write_metrics(&metrics).expect("final metrics written");
        let after = std::fs::read_to_string(&metrics).expect("final metrics read");
        assert_eq!(cli_nacm_counter(&after), valeur_avant + 1);
        let _ = std::fs::remove_dir_all(folder);
    }

    /// Server with an isolated copy of the `nokia-sros` profile and a declared simulator device
    /// whose host key is recorded; returns what the `generate_profile_` tests need.
    async fn generate_profile_bench(
        name: &str,
        nacm: Option<crate::nacm_equipements::NacmEquipements>,
    ) -> (
        PathBuf,
        Arc<Server>,
        ServerCore,
        DeviceId,
        nos_testkit::sim_netconf::SimulatorHandle,
    ) {
        use nos_north::tls::Core;
        let user = std::env::var("CARGO_PKG_NAME").expect("test variable defined");
        let secret = std::env::var("CARGO_MANIFEST_DIR").expect("test secret defined");
        let simulator = start_nokia_simulator_j2(&user, &secret).await;
        let folder = folder_test(name);
        let profiles = folder.join("profils");
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles/nokia-sros");
        std::fs::create_dir_all(profiles.join("nokia-sros")).expect("profile folder created");
        std::fs::copy(
            source.join("profil.yaml"),
            profiles.join("nokia-sros").join("profil.yaml"),
        )
        .expect("profile copied");
        let configuration = Configuration {
            data: folder.join("donnees"),
            cache_schemas: folder.join("cache-schemas"),
            profiles,
            ..Configuration::default()
        };
        let server = Arc::new(Server::open(&configuration).expect("test server opened"));
        let schema_server = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    nos_testkit::sim_sros::MODULE_NOKIA_CONF_TEST,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module added")
                .compile()
                .expect("compiled schema"),
        );
        let mut core = ServerCore::new(Arc::clone(&server), schema_server);
        if let Some(nacm) = nacm {
            core = core.avec_nacm_equipements(nacm);
        }
        let alice = identity_cli_test("alice");
        let id = DeviceId::new("sros1").expect("valid name");
        core.manage_device(
            &alice,
            cli_test_record(
                "sros1",
                simulator.address().port(),
                "CARGO_PKG_NAME",
                "CARGO_MANIFEST_DIR",
            ),
        )
        .await
        .expect("device added");
        core.manage_device(
            &alice,
            nos_north::tls::DeviceRequest::RecoverHostKeys(id.clone()),
        )
        .await
        .expect("host key recorded");
        (folder, server, core, id, simulator)
    }

    fn profile_options(name: &str, overwrite: bool) -> nos_north::tls::OptionsProfilNord {
        nos_north::tls::OptionsProfilNord {
            name: name.to_owned(),
            brand: None,
            model: None,
            family: None,
            overwrite,
        }
    }

    // requirement: NSO-DEVICE-SCHEMAS-01
    // requirement: BRIEF-SEC-5
    #[tokio::test]
    async fn generate_profile_writes_a_file_read_back_and_refuses_a_second_call() {
        use nos_north::tls::Core;
        let (folder, server, core, id, simulator) =
            generate_profile_bench("generer-profil-ecriture", None).await;
        let alice = identity_cli_test("alice");
        let secret = std::env::var("CARGO_MANIFEST_DIR").expect("test secret defined");

        let result = core
            .generer_profil(&alice, &id, &profile_options("mon-profil", false))
            .await
            .expect("profile generated");
        let file = server.profiles_dir.join("mon-profil").join("profil.yaml");
        let content = std::fs::read_to_string(&file).expect("file written");
        let profile = nos_connect::profile::DeviceProfile::from_yaml(&content)
            .expect("the written profile is re-read by from_yaml");
        assert_eq!(profile.name, "mon-profil");
        assert_eq!(profile.brand, "nokia");
        assert!(
            result.succeeded && result.text.contains("mon-profil"),
            "{result:?}"
        );
        assert!(result.text.contains("registre.yaml"), "{result:?}");

        // No secret, address or credentials variable name in the file nor in the text.
        for text in [&content, &result.text] {
            for forbidden in [
                secret.as_str(),
                "CARGO_PKG_NAME",
                "CARGO_MANIFEST_DIR",
                "127.0.0.1",
            ] {
                assert!(!text.contains(forbidden), "{forbidden} present in {text}");
            }
        }
        // The registry is never touched.
        assert!(!server.profiles_dir.join("registre.yaml").exists());

        // Second call: refused, file unchanged; with overwrite: accepted.
        std::fs::write(&file, "# marker\n").expect("marker written");
        let second = core
            .generer_profil(&alice, &id, &profile_options("mon-profil", false))
            .await;
        assert!(second.is_err(), "second call refused");
        assert_eq!(
            std::fs::read_to_string(&file).expect("file re-read"),
            "# marker\n"
        );
        core.generer_profil(&alice, &id, &profile_options("mon-profil", true))
            .await
            .expect("overwrite accepted");
        let rewritten = std::fs::read_to_string(&file).expect("file re-read");
        assert!(rewritten.contains("name: mon-profil"), "{rewritten}");
        drop(simulator);
        drop(core);
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: BRIEF-SEC-5
    #[tokio::test]
    async fn generate_profile_refuses_a_name_leaving_the_profiles_folder() {
        use nos_north::tls::Core;
        let (folder, server, core, id, simulator) =
            generate_profile_bench("generer-profil-nom", None).await;
        let alice = identity_cli_test("alice");
        for bad in ["../x", "A", "", "a/b"] {
            let outcome = core
                .generer_profil(&alice, &id, &profile_options(bad, true))
                .await;
            assert!(outcome.is_err(), "name {bad:?} refused");
        }
        let names: Vec<String> = std::fs::read_dir(&server.profiles_dir)
            .expect("folder read")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["nokia-sros".to_owned()]);
        assert!(!folder.join("x").exists());
        drop(simulator);
        drop(core);
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: NSO-OPS-NACM-03
    #[tokio::test]
    async fn generate_profile_nacm_denial_creates_no_file() {
        use nos_north::tls::Core;
        let policy: yaml_serde::Value = yaml_serde::from_str(
            "cmd_exec_default: permit\ngroups: {lecteurs: [bob]}\nrules: [{name: deny-gen, groups: [lecteurs], command: [devices, device, '*', generate-profile], access: exec, action: deny}]\n",
        )
        .expect("valid policy YAML");
        let nacm =
            crate::nacm_equipements::NacmEquipements::from_yaml(&policy).expect("compiled policy");
        let (folder, server, core, id, simulator) =
            generate_profile_bench("generer-profil-nacm", Some(nacm)).await;
        let outcome = core
            .generer_profil(
                &identity_cli_test("bob"),
                &id,
                &profile_options("mon-profil", false),
            )
            .await;
        assert!(matches!(
            outcome,
            Err(NorthError::Protocol {
                label: nos_north::errors::ErrorLabel::AccessDenied,
                ..
            })
        ));
        assert!(!server.profiles_dir.join("mon-profil").exists());
        core.generer_profil(
            &identity_cli_test("alice"),
            &id,
            &profile_options("mon-profil", false),
        )
        .await
        .expect("authorized user");
        assert!(
            server
                .profiles_dir
                .join("mon-profil")
                .join("profil.yaml")
                .is_file()
        );
        drop(simulator);
        drop(core);
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    const NCS_DEVICES_MODULE: &str = r#"module tailf-ncs { yang-version 1.1; namespace "http://tail-f.com/yang/ncs"; prefix ncs;
        container devices { list device { key name; leaf name { type string; } leaf address { type string; } leaf port { type uint16; } leaf authgroup { type string; }
          container device-type { container netconf { presence "netconf"; } } } } }"#;

    async fn devices_core_bench(
        name: &str,
        policy: Option<&str>,
    ) -> (PathBuf, Arc<Server>, ServerCore) {
        let folder = folder_test(name);
        let configuration = Configuration {
            data: folder.join("donnees"),
            cache_schemas: folder.join("cache-schemas"),
            profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
            ..Configuration::default()
        };
        let server = Arc::new(Server::open(&configuration).expect("server opened"));
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(NCS_DEVICES_MODULE, nos_yang::context::FormatSource::Yang)
                .expect("ncs module")
                .compile()
                .expect("schema"),
        );
        let device = Device::new(
            "r1",
            "192.0.2.10",
            "cli-profile",
            nos_devices::inventory::CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        )
        .expect("device");
        Inventory::on(&server.store)
            .add(device, &["cli-profile".to_owned()], "alice", Timestamp(1))
            .expect("device added");
        let mut core = ServerCore::new(Arc::clone(&server), schema);
        if let Some(policy) = policy {
            let value: yaml_serde::Value = yaml_serde::from_str(policy).expect("policy YAML");
            core = core.avec_nacm_equipements(
                crate::nacm_equipements::NacmEquipements::from_yaml(&value).expect("policy"),
            );
        }
        (folder, server, core)
    }

    #[tokio::test]
    async fn reading_devices_projects_the_inventory_only_when_asked() {
        use nos_north::tls::{Core, Datastore, NorthboundTarget, ReadVersion};
        let (folder, server, core) = devices_core_bench("projection-devices", None).await;
        let alice = identity_cli_test("alice");
        let devices = nos_data::path::DataPath::parse("/tailf-ncs:devices").expect("path");
        let tree = core
            .read_config(
                &alice,
                Datastore::Running,
                &NorthboundTarget::Server(devices),
                ReadVersion::Current,
            )
            .await
            .expect("read")
            .expect("tree");
        let address =
            nos_data::path::DataPath::parse("/tailf-ncs:devices/device[name='r1']/address")
                .expect("path");
        let node = tree.obtain(&address).expect("the device address is served");
        assert_eq!(
            node.value().map(|value| value.canonical_form()).as_deref(),
            Some("192.0.2.10")
        );
        let group =
            nos_data::path::DataPath::parse("/tailf-ncs:devices/device[name='r1']/authgroup")
                .expect("path");
        assert_eq!(
            tree.obtain(&group)
                .and_then(|node| node.value().map(|value| value.canonical_form()))
                .as_deref(),
            Some("default")
        );
        let root = core
            .read_config(
                &alice,
                Datastore::Running,
                &NorthboundTarget::Server(nos_data::path::DataPath::root()),
                ReadVersion::Current,
            )
            .await
            .expect("read")
            .expect("tree");
        assert!(
            root.obtain(&address).is_none(),
            "a read that does not ask for /devices is unchanged"
        );
        drop(core);
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    // requirement: NSO-OPS-NACM-03
    #[tokio::test]
    async fn data_rules_gate_reads_and_writes_of_the_server_tree() {
        use nos_north::tls::{AccessAction, Core, Datastore, NorthboundTarget, ReadVersion};
        let (folder, server, core) = devices_core_bench(
            "nacm-donnees",
            Some(
                "groups: {admins: [root], readers: [bob]}\nrules:\n  - {name: readers-read, groups: [readers], path: /tailf-ncs:devices, access: read, action: permit}\n  - {name: others-no-port, path: \"/tailf-ncs:devices/device[name='r1']/port\", access: read, action: deny}\ndata_write_default: deny\n",
            ),
        )
        .await;
        let devices = nos_data::path::DataPath::parse("/tailf-ncs:devices").expect("path");
        let target = NorthboundTarget::Server(devices);
        // Writes: denied by default for a reader, allowed for an administrator.
        assert!(
            core.authorize(&identity_cli_test("bob"), AccessAction::Write, &target)
                .is_err()
        );
        assert!(
            core.authorize(&identity_cli_test("root"), AccessAction::Write, &target)
                .is_ok()
        );
        // Reads: the reader sees the address, an unlisted user does not see the denied port.
        let read = |name: &'static str| {
            let core = &core;
            let target = target.clone();
            async move {
                core.read_config(
                    &identity_cli_test(name),
                    Datastore::Running,
                    &target,
                    ReadVersion::Current,
                )
                .await
                .expect("read")
                .expect("tree")
            }
        };
        let address =
            nos_data::path::DataPath::parse("/tailf-ncs:devices/device[name='r1']/address")
                .expect("path");
        let port = nos_data::path::DataPath::parse("/tailf-ncs:devices/device[name='r1']/port")
            .expect("path");
        let for_bob = read("bob").await;
        assert!(for_bob.obtain(&address).is_some());
        assert!(
            for_bob.obtain(&port).is_some(),
            "the reader rule comes first"
        );
        let for_root = read("root").await;
        assert!(for_root.obtain(&port).is_some());
        let for_nobody = read("carol").await;
        assert!(
            for_nobody.obtain(&port).is_none(),
            "a denied leaf is omitted from the read"
        );
        drop(core);
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    fn cli_nacm_counter(metrics: &str) -> u64 {
        metrics
            .lines()
            .find(|line| line.starts_with("nos_nacm_denials_total{gate=\"cli\"}"))
            .and_then(|line| line.split_whitespace().last())
            .and_then(|value| value.parse().ok())
            .unwrap_or_default()
    }

    #[test]
    fn gnmi_profile_is_routed_to_the_builtin_gnmi_adapter() {
        let yaml = include_str!("../../../profiles/arista-eos/profil.yaml");
        let profile = DeviceProfile::from_yaml(yaml).expect("gNMI profile");
        let settings = adapter_settings(&profile).expect("a gNMI profile goes through an adapter");
        assert_eq!(settings.package, GNMI_ADAPTER_PACKAGE);
        assert_eq!(settings.port, Some(6030));
        assert!(matches!(settings, Cow::Owned(_)));
        assert!(settings.credential_refs.is_empty());
        let rendered = settings.settings.to_string();
        assert!(rendered.contains("openconfig"), "{rendered}");
        assert!(rendered.contains("/interfaces"), "{rendered}");
    }

    #[tokio::test]
    async fn candidate_read_does_not_materialize_entry_and_cli_host_name_is_exposed() {
        use nos_north::tls::{Core, Datastore, NorthboundTarget, ReadVersion};
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("user variable");
        let secret = std::env::var(var_p).expect("secret variable");
        let sim = start_nokia_simulator(&user, &secret).await;
        let folder = folder_test("candidate-read-clean");

        let server = Arc::new(
            Server::open(&Configuration {
                data: folder.join("data"),
                cache_schemas: folder.join("cache"),
                profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
                ..Configuration::default()
            })
            .expect("server opened"),
        );
        let dev_id = DeviceId::new("r1").expect("device id");
        server
            .add_device(
                Device::new(
                    "r1",
                    "127.0.0.1",
                    "nokia-sros",
                    nos_devices::inventory::CredentialsSource::Environment {
                        user: var_u.to_owned(),
                        password: var_p.to_owned(),
                    },
                    &sim.fingerprint_host_key(),
                )
                .expect("device")
                .with_port(sim.address().port()),
                "alice",
            )
            .await
            .expect("device added");
        server.sync_from(&dev_id, "alice").await.expect("r1 synced");

        let schema = Arc::new(
            crate::server_schema::build(
                Some(&nos_compat::ncs_models::NcsModelSource::embedded()),
                &[],
            )
            .expect("server schema")
            .schema,
        );
        let core = ServerCore::new(Arc::clone(&server), schema)
            .with_cli_host_name(Some("nos-edge-gw".to_owned()));
        assert_eq!(Core::cli_host_name(&core), Some("nos-edge-gw"));

        let alice = identity_cli_test("alice");
        let target = NorthboundTarget::Device {
            id: dev_id.clone(),
            path: nos_data::path::DataPath::root(),
        };
        let read_tree = core
            .read_config(&alice, Datastore::Candidate, &target, ReadVersion::Current)
            .await
            .expect("candidate read")
            .expect("tree returned");
        assert!(read_tree.size() > 0);
        assert!(
            !core
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&dev_id),
            "reading Datastore::Candidate must not insert an entry into self.candidate"
        );

        sim.stop().await;
        drop(core);
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[tokio::test]
    async fn service_augmenting_ncs_services_supports_native_preview_untouched_devices_day2_rpcs_and_git_snapshot()
     {
        use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
        use nos_data::value::DataValue;
        use nos_north::tls::{
            Core, DryRunPreviewFormat, NorthCommitOptions, NorthboundModification,
            ServiceRequest as NorthServiceRequest,
        };

        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("user variable defined");
        let secret = std::env::var(var_p).expect("secret variable defined");
        let sim1 = start_nokia_simulator(&user, &secret).await;
        let sim2 = start_nokia_simulator(&user, &secret).await;
        let folder = folder_test("lot5-ncs-service-ops");

        let pkg_root = folder.join("packages");
        let pkg_yang = pkg_root.join("vpn-pkg").join("src").join("yang");
        std::fs::create_dir_all(&pkg_yang).expect("pkg yang dir");
        std::fs::write(
            pkg_root.join("vpn-pkg").join("package-meta-data.xml"),
            "<ncs-package xmlns=\"http://tail-f.com/ns/ncs-packages\"><name>vpn-pkg</name><package-version>1.0</package-version></ncs-package>",
        )
        .expect("package metadata");
        let yang_service = r#"module vpn-pkg {
            yang-version 1.1;
            namespace "urn:lot5:vpn";
            prefix vp;
            import tailf-ncs { prefix ncs; }
            augment "/ncs:services" {
                list vpn {
                    key "name";
                    ncs:servicepoint "vpn-service";
                    leaf name { type string; }
                }
            }
        }"#;
        let yang_file = pkg_yang.join("vpn-pkg.yang");
        std::fs::write(&yang_file, yang_service).expect("service yang written");

        let server = Arc::new(
            Server::open(&Configuration {
                data: folder.join("data"),
                cache_schemas: folder.join("cache"),
                profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
                packages: Some(pkg_root.clone()),
                ..Configuration::default()
            })
            .expect("server opened"),
        );

        for (name, sim) in [("r1", &sim1), ("r2", &sim2)] {
            let port = sim.address().port().to_string();
            let fp = sim.fingerprint_host_key();
            let (code, _, errors) = execute_without_secret(
                &[
                    "device",
                    name,
                    "add",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    &port,
                    "--profile",
                    "nokia-sros",
                    "--host-fingerprint",
                    &fp,
                    "--var-user",
                    var_u,
                    "--var-password",
                    var_p,
                ],
                &server,
                &secret,
            )
            .await;
            assert_eq!(code, ExitCode::Success, "{errors}");
            let (code, _, errors) =
                execute_without_secret(&["device", name, "sync-from"], &server, &secret).await;
            assert_eq!(code, ExitCode::Success, "{errors}");
        }

        let effect = nos_services::template::evaluation::DeviceEffect {
            device: "r1".to_owned(),
            path: nos_data::path::DataPath::parse(
                "/nokia-conf:configure/nokia-conf:system/nokia-conf:name",
            )
            .expect("path"),
            operation: nos_services::template::OperationTemplate::Replacement,
            value: Some(DataValue::Chain("sr-lot5".to_owned())),
            insertion: None,
        };
        server
            .services_registry
            .record(
                "vpn-service",
                Implementation::Callback(Arc::new(DeviceFixtureCallback { effect })),
            )
            .expect("callback registered");

        // OP-BUG-05: `compute_service(..., PreviewFormat::Native, false)` must schedule a PlanTransaction!
        let create_req = nos_north::commands::ServiceRequest::Create {
            point: "vpn-service".to_owned(),
            data_xml: "<services xmlns=\"http://tail-f.com/ns/ncs\"><vpn xmlns=\"urn:lot5:vpn\"><name>v1</name></vpn></services>".to_owned(),
        };
        let native_proj = server
            .compute_service(
                &create_req,
                nos_services::preview::PreviewFormat::Native,
                false,
            )
            .await
            .expect("Native service preview must succeed");
        assert!(!native_proj.empty);
        assert!(native_proj.fingerprint.is_some());
        assert!(native_proj.text.contains("sr-lot5"), "{}", native_proj.text);
        assert!(
            !native_proj.text.contains("r2"),
            "untouched device r2 must not appear in preview: {}",
            native_proj.text
        );

        let served = crate::server_schema::build(
            Some(&nos_compat::ncs_models::NcsModelSource::embedded()),
            &[crate::server_schema::PackageYang {
                package: "vpn-pkg".to_owned(),
                files: vec![yang_file],
            }],
        )
        .expect("served schema built");
        let server_schema = Arc::new(served.schema);
        let core = ServerCore::new(Arc::clone(&server), Arc::clone(&server_schema));
        let alice = identity_cli_test("alice");

        // OP-BUG-07 & OP-BUG-18: Northbound service write plan excludes untouched r2 and supports
        // structured `preview_plan` in both Native and Xml without consuming the plan.
        let wanted_service_tree = nos_data::codec_xml::decoder_xml(
            &server_schema,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><services xmlns="http://tail-f.com/ns/ncs"><vpn xmlns="urn:lot5:vpn"><name>v1</name></vpn></services></data>"#,
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .expect("service tree decoded");
        let north_plan = Core::prepare_plan(
            &core,
            &alice,
            vec![NorthboundModification {
                device: None,
                target: ModificationTarget::Wanted(wanted_service_tree),
            }],
        )
        .await
        .expect("northbound service plan computed");
        assert!(!north_plan.empty);
        assert_eq!(north_plan.devices, vec![DeviceId::new("r1").expect("r1")]);

        let dry_native =
            Core::preview_plan(&core, &alice, &north_plan, DryRunPreviewFormat::Native)
                .await
                .expect("native preview_plan")
                .expect("structured preview supported");
        assert_eq!(dry_native.len(), 1);
        assert_eq!(dry_native[0].name, "r1");
        assert!(
            dry_native[0].data.contains("sr-lot5"),
            "{}",
            dry_native[0].data
        );

        let dry_xml = Core::preview_plan(&core, &alice, &north_plan, DryRunPreviewFormat::Xml)
            .await
            .expect("xml preview_plan")
            .expect("structured xml preview supported");
        assert_eq!(dry_xml.len(), 1);
        assert_eq!(dry_xml[0].name, "r1");
        assert!(
            dry_xml[0]
                .data
                .starts_with("<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">"),
            "{}",
            dry_xml[0].data
        );

        // Plan was NOT consumed by `preview_plan`: `apply_plan` commits cleanly!
        let commit_res = Core::apply_plan(
            &core,
            &alice,
            &north_plan,
            &NorthCommitOptions::new_items("restconf PUT /tailf-ncs:services"),
        )
        .await
        .expect("service commit applied");
        assert!(commit_res.version.is_some());

        // OP-BUG-15.b: Live instance counts resolve `/tailf-ncs:services/vpn[name='v1']`.
        assert_eq!(
            server.active_service_instances_counts().get("vpn-service"),
            Some(&1)
        );

        // OP-BUG-17: `modifications_service` resolves `/tailf-ncs:services/vpn[name='v1']`!
        let mods = server
            .modifications_service(
                "vpn-service",
                "v1",
                false,
                nos_services::preview::FormatModifications::Cli,
            )
            .await
            .expect("get-modifications must find /ncs:services instance");
        assert!(mods.contains("sr-lot5"), "{mods}");

        // OP-BUG-08.c: `Core::manage_service` + YANG RPCs (`service-check-sync`, `service-get-modifications`, `service-redeploy`).
        let sync_res = Core::manage_service(
            &core,
            &alice,
            NorthServiceRequest::CheckSync {
                point: "vpn-service".to_owned(),
                key: "v1".to_owned(),
            },
        )
        .await
        .expect("manage_service check-sync");
        assert!(sync_res.succeeded && sync_res.text.contains("in-sync: true"));

        let redeploy_dry = Core::manage_service(
            &core,
            &alice,
            NorthServiceRequest::Redeploy {
                point: "vpn-service".to_owned(),
                key: "v1".to_owned(),
                dry_run: true,
            },
        )
        .await
        .expect("manage_service redeploy dry-run");
        assert!(redeploy_dry.succeeded);

        let build_rpc = |rpc_name: &str, extra: Vec<(&str, DataValue)>| {
            let op_path = nos_data::path::DataPath::parse(&format!("/nos-server:{rpc_name}"))
                .expect("rpc path");
            let rpc_node = server_schema
                .node(&op_path.to_string())
                .expect("rpc schema");
            let input_node = rpc_node
                .children()
                .into_iter()
                .find(|n| n.kind() == nos_yang::schema::NodeKind::Entry)
                .expect("input schema");
            let leaf_id = |name: &str| {
                input_node
                    .children()
                    .into_iter()
                    .find(|n| n.name() == name)
                    .expect("input leaf")
                    .id()
            };
            let mut nodes = vec![
                NodeOperation::Leaf {
                    node: leaf_id("point"),
                    value: DataValue::Chain("vpn-service".to_owned()),
                },
                NodeOperation::Leaf {
                    node: leaf_id("key"),
                    value: DataValue::Chain("v1".to_owned()),
                },
            ];
            for (k, v) in extra {
                nodes.push(NodeOperation::Leaf {
                    node: leaf_id(k),
                    value: v,
                });
            }
            OperationTree {
                schema: Arc::clone(&server_schema),
                operation: op_path,
                direction: OperationDirection::Entry,
                nodes,
            }
        };

        let check_out = Core::execute_operation(
            &core,
            &alice,
            None,
            build_rpc("service-check-sync", Vec::new()),
        )
        .await
        .expect("service-check-sync rpc")
        .expect("rpc output");
        assert_eq!(check_out.nodes.len(), 2);

        let mods_out = Core::execute_operation(
            &core,
            &alice,
            None,
            build_rpc("service-get-modifications", Vec::new()),
        )
        .await
        .expect("service-get-modifications rpc")
        .expect("rpc output");
        assert_eq!(mods_out.nodes.len(), 1);

        let redeploy_out = Core::execute_operation(
            &core,
            &alice,
            None,
            build_rpc(
                "service-redeploy",
                vec![("dry-run", DataValue::Boolean(false))],
            ),
        )
        .await
        .expect("service-redeploy rpc")
        .expect("rpc output");
        assert_eq!(redeploy_out.nodes.len(), 1);

        // OP-BUG-16.a: After a subsequent unrelated commit, `git_snapshot` still includes `v1` (`version <= number`).
        let later_commit = server
            .add_device(
                Device::new(
                    "r3",
                    "192.0.2.99",
                    "nokia-sros",
                    nos_devices::inventory::CredentialsSource::Environment {
                        user: var_u.to_owned(),
                        password: var_p.to_owned(),
                    },
                    "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                )
                .expect("r3"),
                "alice",
            )
            .await
            .expect("r3 added");
        let (snap, _, _) = server
            .git_snapshot(later_commit)
            .expect("git snapshot at later commit");
        assert!(
            snap.tree
                .services
                .keys()
                .any(|svc| svc.type_service == "vpn" && svc.instance == "v1"),
            "service instance written at earlier commit must remain in snapshot: {:?}",
            snap.tree.services.keys().collect::<Vec<_>>()
        );

        let undeploy_dry = Core::execute_operation(
            &core,
            &alice,
            None,
            build_rpc(
                "service-undeploy",
                vec![("dry-run", DataValue::Boolean(true))],
            ),
        )
        .await
        .expect("service-undeploy dry-run rpc")
        .expect("rpc output");
        assert_eq!(undeploy_dry.nodes.len(), 1);

        let undeploy_out = Core::execute_operation(
            &core,
            &alice,
            None,
            build_rpc(
                "service-undeploy",
                vec![("dry-run", DataValue::Boolean(false))],
            ),
        )
        .await
        .expect("service-undeploy rpc")
        .expect("rpc output");
        assert_eq!(undeploy_out.nodes.len(), 1);

        // Built-in RESTCONF `commit-queue-list` and `commit-queue-action` RPCs.
        let cq_list_path =
            nos_data::path::DataPath::parse("/nos-server:commit-queue-list").expect("cq list path");
        let cq_list_out = Core::execute_operation(
            &core,
            &alice,
            None,
            nos_data::codec_json::OperationTree {
                schema: Arc::clone(&server_schema),
                operation: cq_list_path,
                direction: nos_data::codec_json::OperationDirection::Entry,
                nodes: Vec::new(),
            },
        )
        .await
        .expect("commit-queue-list rpc")
        .expect("cq list output");
        assert_eq!(cq_list_out.nodes.len(), 1);

        let cq_action_path = nos_data::path::DataPath::parse("/nos-server:commit-queue-action")
            .expect("cq action path");
        let cq_action_node = server_schema
            .node("/nos-server:commit-queue-action")
            .expect("cq action node");
        let cq_input = cq_action_node
            .children()
            .into_iter()
            .find(|n| n.kind() == nos_yang::schema::NodeKind::Entry)
            .expect("cq action input");
        let action_leaf_id = cq_input
            .children()
            .into_iter()
            .find(|n| n.name() == "action")
            .expect("action leaf")
            .id();
        let device_leaf_id = cq_input
            .children()
            .into_iter()
            .find(|n| n.name() == "device")
            .expect("device leaf")
            .id();
        let timeout_leaf_id = cq_input
            .children()
            .into_iter()
            .find(|n| n.name() == "timeout-s")
            .expect("timeout-s leaf")
            .id();
        let cq_clear_out = Core::execute_operation(
            &core,
            &alice,
            None,
            nos_data::codec_json::OperationTree {
                schema: Arc::clone(&server_schema),
                operation: cq_action_path.clone(),
                direction: nos_data::codec_json::OperationDirection::Entry,
                nodes: vec![nos_data::codec_json::NodeOperation::Leaf {
                    node: action_leaf_id,
                    value: DataValue::Chain("clear".to_owned()),
                }],
            },
        )
        .await
        .expect("commit-queue-action clear rpc")
        .expect("cq clear output");
        assert_eq!(cq_clear_out.nodes.len(), 1);

        let cq_purge_out = Core::execute_operation(
            &core,
            &alice,
            None,
            nos_data::codec_json::OperationTree {
                schema: Arc::clone(&server_schema),
                operation: cq_action_path.clone(),
                direction: nos_data::codec_json::OperationDirection::Entry,
                nodes: vec![
                    nos_data::codec_json::NodeOperation::Leaf {
                        node: action_leaf_id,
                        value: DataValue::Chain("purge".to_owned()),
                    },
                    nos_data::codec_json::NodeOperation::Leaf {
                        node: device_leaf_id,
                        value: DataValue::Chain("r1".to_owned()),
                    },
                ],
            },
        )
        .await
        .expect("commit-queue-action purge rpc")
        .expect("cq purge output");
        assert_eq!(cq_purge_out.nodes.len(), 1);

        let cq_wait_empty_out = Core::execute_operation(
            &core,
            &alice,
            None,
            nos_data::codec_json::OperationTree {
                schema: Arc::clone(&server_schema),
                operation: cq_action_path.clone(),
                direction: nos_data::codec_json::OperationDirection::Entry,
                nodes: vec![
                    nos_data::codec_json::NodeOperation::Leaf {
                        node: action_leaf_id,
                        value: DataValue::Chain("wait-until-empty".to_owned()),
                    },
                    nos_data::codec_json::NodeOperation::Leaf {
                        node: timeout_leaf_id,
                        value: DataValue::Chain("1".to_owned()),
                    },
                ],
            },
        )
        .await
        .expect("commit-queue-action wait-until-empty rpc")
        .expect("cq wait-empty output");
        assert_eq!(cq_wait_empty_out.nodes.len(), 1);

        for action_needing_id in ["lock", "unlock", "delete", "prune", "wait-until-completed"] {
            let err = Core::execute_operation(
                &core,
                &alice,
                None,
                nos_data::codec_json::OperationTree {
                    schema: Arc::clone(&server_schema),
                    operation: cq_action_path.clone(),
                    direction: nos_data::codec_json::OperationDirection::Entry,
                    nodes: vec![nos_data::codec_json::NodeOperation::Leaf {
                        node: action_leaf_id,
                        value: DataValue::Chain(action_needing_id.to_owned()),
                    }],
                },
            )
            .await
            .expect_err("action without id must fail");
            assert!(
                err.to_string().contains("missing required leaf 'id'"),
                "expected missing-id error for {action_needing_id}, got: {err}"
            );
        }

        let bogus_err = Core::execute_operation(
            &core,
            &alice,
            None,
            nos_data::codec_json::OperationTree {
                schema: Arc::clone(&server_schema),
                operation: cq_action_path,
                direction: nos_data::codec_json::OperationDirection::Entry,
                nodes: vec![nos_data::codec_json::NodeOperation::Leaf {
                    node: action_leaf_id,
                    value: DataValue::Chain("bogus".to_owned()),
                }],
            },
        )
        .await
        .expect_err("unknown action must fail");
        assert!(
            bogus_err
                .to_string()
                .contains("unknown commit-queue action"),
            "unexpected error for bogus action: {bogus_err}"
        );

        sim1.stop().await;
        sim2.stop().await;
        drop(core);
        drop(server);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[tokio::test]
    async fn rejected_profiles_explain_cause_and_security_rules_receive_real_device_context() {
        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("user variable");
        let secret = std::env::var(var_p).expect("secret variable");
        let sim = start_nokia_simulator(&user, &secret).await;
        let folder = folder_test("lot5-profiles-and-rules");

        let profiles_dir = folder.join("profiles");
        let sros_dir = profiles_dir.join("nokia-sros");
        let comm_dir = profiles_dir.join("comm-router");
        let broken_dir = profiles_dir.join("broken-router");
        std::fs::create_dir_all(&sros_dir).expect("sros dir");
        std::fs::create_dir_all(&comm_dir).expect("comm dir");
        std::fs::create_dir_all(&broken_dir).expect("broken dir");

        let sros_yaml = include_str!("../../../profiles/nokia-sros/profil.yaml");
        std::fs::write(sros_dir.join("profil.yaml"), sros_yaml).expect("sros written");
        std::fs::write(
            comm_dir.join("profil.yaml"),
            sros_yaml.replace("name: nokia-sros", "name: comm-router"),
        )
        .expect("comm written");
        std::fs::write(
            broken_dir.join("profil.yaml"),
            "name: broken-router\nunknown_key: true\n",
        )
        .expect("broken written");

        // `verify_server_profiles_directory` catches broken `profil.yaml` files explicitly.
        let verify_err = format!(
            "{:#}",
            verify_server_profiles_directory(&profiles_dir)
                .expect_err("broken profile must fail directory verification")
        );
        assert!(verify_err.contains("broken-router"), "{verify_err}");

        let levels = std::collections::BTreeMap::from([
            ("nokia-sros".to_owned(), "simulateur".to_owned()),
            ("comm-router".to_owned(), "communautaire".to_owned()),
        ]);
        let j7 =
            crate::operations_j7::SettingsJ7::from_configuration(&crate::config::ConfigurationJ7 {
                // Standard rules include `$management` protection and `mass-deletion`; disable only
                // `$management` here if simulator config has no IP interface matching 127.0.0.1,
                // while keeping `mass-deletion` active to prove `base_size` is populated!
                rules: Some(
                    yaml_serde::from_str("disabled: [management-intouchable]\n")
                        .expect("rules yaml"),
                ),
                ..crate::config::ConfigurationJ7::default()
            })
            .expect("j7 settings");

        let server = Server::open_with_j7(
            &Configuration {
                data: folder.join("data"),
                cache_schemas: folder.join("cache"),
                profiles: profiles_dir,
                ..Configuration::default()
            },
            false,
            &levels,
            &j7,
        )
        .expect("server opened with j7 rules");

        // Adding a device with a community-disabled or broken profile reports the exact reason!
        for (bad_profile, expected_reason) in [
            ("comm-router", "admit_community_profiles: false"),
            ("broken-router", "broken-router"),
        ] {
            let err = server
                .add_device(
                    Device::new(
                        "bad1",
                        "127.0.0.1",
                        bad_profile,
                        nos_devices::inventory::CredentialsSource::Environment {
                            user: var_u.to_owned(),
                            password: var_p.to_owned(),
                        },
                        "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    )
                    .expect("device"),
                    "alice",
                )
                .await
                .expect_err("rejected profile must be refused");
            let msg = err.to_string();
            assert!(
                msg.contains(expected_reason),
                "expected '{expected_reason}' in '{msg}'"
            );
        }

        // Add r1 with `nokia-sros`, sync-from, and verify `with_security_rules` populates real DeviceContext!
        let port = sim.address().port();
        let fp = sim.fingerprint_host_key();
        server
            .add_device(
                Device::new(
                    "r1",
                    "127.0.0.1",
                    "nokia-sros",
                    nos_devices::inventory::CredentialsSource::Environment {
                        user: var_u.to_owned(),
                        password: var_p.to_owned(),
                    },
                    &fp,
                )
                .expect("r1")
                .with_port(port),
                "alice",
            )
            .await
            .expect("r1 added");
        server
            .sync_from(&DeviceId::new("r1").expect("r1"), "alice")
            .await
            .expect("r1 synced");

        let r1_id = DeviceId::new("r1").expect("r1");
        let current = server
            .read_config(&r1_id, None)
            .await
            .expect("read r1")
            .expect("r1 config present");
        let mut desired = current.clone();
        desired
            .define_text(
                &nos_data::path::DataPath::parse(
                    "/nokia-conf:configure/nokia-conf:system/nokia-conf:name",
                )
                .expect("path"),
                "sr-rules-ok",
            )
            .expect("set name");
        let tx_plan = server
            .schedule_transaction(
                vec![(r1_id.clone(), ModificationTarget::Wanted(desired))],
                None,
                None,
            )
            .await
            .expect("scheduled");
        let tx_report = server
            .apply_transaction(&tx_plan, Some(tx_plan.fingerprint), "test j7 ctx", "alice")
            .await
            .expect("transaction with J7 rules succeeded");
        assert!(matches!(
            tx_report.outcome,
            nos_txn::transaction::TransactionResult::WasApplied { .. }
        ));

        sim.stop().await;
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn reload_profiles_updates_registry_in_place_and_keeps_previous_on_error() {
        let dir = std::env::temp_dir().join(format!(
            "nos-reload-profiles-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let profiles_dir = dir.join("profiles");
        std::fs::create_dir_all(&profiles_dir).expect("profiles dir");
        let cfg = Configuration {
            data: dir.join("data"),
            profiles: profiles_dir.clone(),
            cache_schemas: dir.join("cache"),
            ..Configuration::default()
        };
        let server = Server::open(&cfg).expect("open server");
        let initial_count = server.profile_names().len();
        assert!(!server.profile_names().contains(&"hot-router".to_owned()));

        // Add a valid profile on disk and hot-reload without restarting.
        let p_dir = profiles_dir.join("hot-router");
        std::fs::create_dir_all(&p_dir).expect("profile dir");
        let p_file = p_dir.join("profil.yaml");
        std::fs::write(
            &p_file,
            "name: hot-router\nbrand: example\nmodel: r1\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"test-mod\"]\ntarget_datastore: running\nread_filters:\n  - '<system xmlns=\"urn:example:sys\"/>'\n",
        )
        .expect("write profile");
        let count = server.reload_profiles().expect("hot reload valid profile");
        assert_eq!(count, initial_count + 1);
        assert!(server.profile_names().contains(&"hot-router".to_owned()));

        // Unreadable profiles directory: reload fails and keeps previously active registry.
        std::fs::remove_dir_all(&profiles_dir).expect("remove profiles dir");
        assert!(server.reload_profiles().is_err());
        assert!(server.profile_names().contains(&"hot-router".to_owned()));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
