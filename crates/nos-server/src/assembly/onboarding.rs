//! Industrial southbound onboarding service (F2):
//! - single-flight bounded LRU [`CompiledSchemaCache`] for `modules.source: local-dir` profiles;
//! - end-to-end `fetch-host-keys` (TOFU strict by default, explicit audited rotation with
//!   `replace = true`, bounded batch probing);
//! - encrypted `authgroups` management, virtual northbound `/tailf-ncs:devices/authgroups`
//!   projection (zero secret in `DataTree`, `server_candidate`, rollback snapshots, or Git
//!   exports), and `nos-onboarding` / `tailf-ncs` RPC & action handlers.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use nos_connect::errors::ConnectionError;
use nos_connect::local_schemas::{CompositeSourceModules, LocalSchemaDirectory, LocalSchemaLimits};
use nos_connect::netconf_client::DeviceSession;
use nos_connect::netconf_transport::{
    Authentication, HostVerification, Secret, SshTarget, TransportNetconf, TransportTimeouts,
};
use nos_connect::profile::DeviceProfile;
use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
use nos_data::merge::{Edition, NodeEdition, OperationKind};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_devices::authgroups::{
    AuthgroupDefinition, AuthgroupEntryInput, AuthgroupEntrySummary, AuthgroupName, AuthgroupStore,
    AuthgroupSummary, SecretBuffer,
};
use nos_devices::errors::DeviceError;
use nos_devices::identifiers::MasterKey;
use nos_devices::inventory::{CredentialsSource, Device, DeviceModification, Inventory};
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::sensitive::MASK;
use nos_north::tls::{
    AccessAction, Identity, NorthCommitOptions, NorthPlan, NorthboundCommitResult, NorthboundTarget,
};
use nos_store::engine::{CommitNumber, DeviceId};
use nos_txn::plan::{Plan, PlanFingerprint};
use nos_yang::context::{ContextBuilder, YangContext};
use nos_yang::library::ModuleSet;
use nos_yang::schema::NodeKind;

use super::{
    FINGERPRINT_TO_RECOVER, Server, ServerCore, adapter_settings, describe_failure,
    device_cli_error, now, operation_values, unconnected_operation_error,
};

/// Default maximum number of distinct compiled [`YangContext`] instances retained in memory.
pub const DEFAULT_COMPILED_SCHEMA_CACHE_CAPACITY: usize = 64;

/// Default concurrency bound for fleet `fetch-host-keys` operations.
pub const DEFAULT_FETCH_HOST_KEYS_PARALLELISM: usize = 16;

/// Maximum concurrency bound for fleet `fetch-host-keys` operations.
pub const MAX_FETCH_HOST_KEYS_PARALLELISM: usize = 64;

/// Cache key identifying a compiled [`YangContext`] shared across devices of the same profile.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SharedSchemaKey {
    /// Declarative profile name.
    pub profile: String,
    /// Deterministic SHA-256 digest of the resolved module set and local YANG index.
    pub content_digest: [u8; 32],
}

impl SharedSchemaKey {
    /// Builds a [`SharedSchemaKey`] from `profile` and `content_digest`.
    pub fn new(profile: impl Into<String>, content_digest: [u8; 32]) -> Self {
        Self {
            profile: profile.into(),
            content_digest,
        }
    }
}

type SchemaOnceCell = Arc<tokio::sync::OnceCell<Arc<YangContext>>>;

struct SchemaLruState {
    entries: HashMap<SharedSchemaKey, SchemaOnceCell>,
    order: VecDeque<SharedSchemaKey>,
}

/// Bounded LRU single-flight cache of compiled [`YangContext`] instances.
///
/// When dozens of tasks concurrently onboard or synchronize devices sharing the same
/// `local-dir` profile, only one `libyang` compilation executes on the blocking pool and every
/// caller receives a clone of the same [`Arc<YangContext>`].
pub struct CompiledSchemaCache {
    capacity: usize,
    inner: Mutex<SchemaLruState>,
    compilations: AtomicU64,
}

impl Default for CompiledSchemaCache {
    fn default() -> Self {
        Self::new(DEFAULT_COMPILED_SCHEMA_CACHE_CAPACITY)
    }
}

impl std::fmt::Debug for CompiledSchemaCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledSchemaCache")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .field("compilations", &self.compilation_count())
            .finish()
    }
}

impl CompiledSchemaCache {
    /// Creates a cache bounded to `capacity` entries (clamped to at least `1`).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            inner: Mutex::new(SchemaLruState {
                entries: HashMap::with_capacity(capacity.min(64)),
                order: VecDeque::with_capacity(capacity.min(64)),
            }),
            compilations: AtomicU64::new(0),
        }
    }

    /// Number of entries currently tracked by the cache.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when the cache holds no entry.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total number of `libyang` compilations actually executed since cache creation.
    pub fn compilation_count(&self) -> u64 {
        self.compilations.load(Ordering::SeqCst)
    }

    fn obtain_cell(&self, key: &SharedSchemaKey) -> SchemaOnceCell {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cell) = guard.entries.get(key).cloned() {
            guard.order.retain(|existing| existing != key);
            guard.order.push_back(key.clone());
            return cell;
        }
        while guard.entries.len() >= self.capacity {
            let Some(oldest) = guard.order.pop_front() else {
                break;
            };
            guard.entries.remove(&oldest);
        }
        let cell = Arc::new(tokio::sync::OnceCell::new());
        guard.entries.insert(key.clone(), Arc::clone(&cell));
        guard.order.push_back(key.clone());
        cell
    }

    fn evict_failed_cell(&self, key: &SharedSchemaKey, cell: &SchemaOnceCell) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard
            .entries
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, cell))
            && cell.get().is_none()
        {
            guard.entries.remove(key);
            guard.order.retain(|existing| existing != key);
        }
    }

    /// Returns a cached [`Arc<YangContext>`] for `key`, or runs `build` once on Tokio's blocking
    /// thread pool while all concurrent callers await the same cell.
    pub async fn get_or_compile<F>(
        &self,
        key: SharedSchemaKey,
        build: F,
    ) -> Result<Arc<YangContext>, ConnectionError>
    where
        F: FnOnce() -> Result<YangContext, ConnectionError> + Send + 'static,
    {
        let cell = self.obtain_cell(&key);
        let result = cell
            .get_or_try_init(|| async {
                self.compilations.fetch_add(1, Ordering::SeqCst);
                let compiled = tokio::task::spawn_blocking(build).await.map_err(|err| {
                    ConnectionError::DeniedOperation {
                        reason: format!("schema compilation task aborted: {err}"),
                    }
                })??;
                Ok(Arc::new(compiled))
            })
            .await
            .cloned();
        if result.is_err() {
            self.evict_failed_cell(&key, &cell);
        }
        result
    }

    /// Synchronous variant used by non-async schema rebuild paths (`obtain_or_rebuild_schema`).
    pub fn get_or_compile_sync<F>(
        &self,
        key: SharedSchemaKey,
        build: F,
    ) -> Result<Arc<YangContext>, ConnectionError>
    where
        F: FnOnce() -> Result<YangContext, ConnectionError>,
    {
        let cell = self.obtain_cell(&key);
        if let Some(existing) = cell.get() {
            return Ok(Arc::clone(existing));
        }
        self.compilations.fetch_add(1, Ordering::SeqCst);
        match build() {
            Ok(compiled) => {
                let arc = Arc::new(compiled);
                let _ = cell.set(Arc::clone(&arc));
                Ok(cell.get().cloned().unwrap_or(arc))
            }
            Err(err) => {
                self.evict_failed_cell(&key, &cell);
                Err(err)
            }
        }
    }
}

/// Policy controlling how `fetch-host-keys` handles already-pinned SSH host key fingerprints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyFetchPolicy {
    /// Strict TOFU: records when unpinned (`FINGERPRINT_TO_RECOVER` or empty), returns
    /// [`HostKeyFetchOutcome::Unchanged`] when matching, and refuses
    /// ([`HostKeyFetchOutcome::ChangedRefused`]) when the remote key differs.
    TofuStrict,
    /// Explicit key rotation (`--replace` / `replace: true`): overwrites a differing fingerprint
    /// and writes an audited `host_key_rotated` event.
    AllowRotation,
}

impl HostKeyFetchPolicy {
    /// Builds the policy from a boolean `replace` flag.
    pub fn from_replace(replace: bool) -> Self {
        if replace {
            Self::AllowRotation
        } else {
            Self::TofuStrict
        }
    }
}

/// Outcome of probing and reconciling one device's SSH host key fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyFetchOutcome {
    /// The device fingerprint was newly recorded (`rotated == false`) or explicitly rotated
    /// (`rotated == true`).
    Updated {
        /// Recorded `SHA256:...` fingerprint.
        fingerprint: String,
        /// Previous pinned fingerprint when `rotated == true`.
        previous: Option<String>,
        /// Whether an existing non-placeholder fingerprint was replaced.
        rotated: bool,
    },
    /// The device already holds the exact `SHA256:...` fingerprint presented by the server.
    Unchanged {
        /// Matching `SHA256:...` fingerprint.
        fingerprint: String,
    },
    /// The server presented a different host key while [`HostKeyFetchPolicy::TofuStrict`] was in
    /// effect; nothing was written to the inventory.
    ChangedRefused {
        /// Currently pinned fingerprint in the inventory.
        expected: String,
        /// Fingerprint received during the SSH handshake.
        received: String,
    },
}

impl HostKeyFetchOutcome {
    /// Canonical YANG enumeration label (`updated`, `unchanged`, `changed-refused`).
    pub fn yang_label(&self) -> &'static str {
        match self {
            Self::Updated { .. } => "updated",
            Self::Unchanged { .. } => "unchanged",
            Self::ChangedRefused { .. } => "changed-refused",
        }
    }
}

/// Per-device outcome of a fleet `fetch-host-keys` batch run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyBatchItem {
    /// Device identifier.
    pub device: DeviceId,
    /// Reconciliation outcome or bounded error message.
    pub outcome: Result<HostKeyFetchOutcome, String>,
}

/// Probes the SSH host key of `host:port` without sending any user credential.
///
/// The SSH transport aborts inside `check_server_key` against `FINGERPRINT_TO_RECOVER` before
/// any authentication message is transmitted (invariant C3).
pub async fn probe_host_key(
    host: &str,
    port: u16,
    timeouts: TransportTimeouts,
) -> Result<String, ConnectionError> {
    let mut target = SshTarget::new_value(
        host,
        "nos-hostkey-probe",
        Authentication::Password(Secret::new(String::new())),
        HostVerification::Fingerprint(FINGERPRINT_TO_RECOVER.to_owned()),
    );
    target.port = port;
    match TransportNetconf::connect_ssh(&target, timeouts).await {
        Err(error) => match error.cause() {
            ConnectionError::HostKeyRefused {
                fingerprint_received,
                ..
            } => Ok(fingerprint_received.clone()),
            _ => Err(error),
        },
        Ok(_) => Err(ConnectionError::DeniedOperation {
            reason: "SSH host key probe unexpectedly matched dummy fingerprint".to_owned(),
        }),
    }
}

fn require_master_key_for_authgroup(
    server: &Server,
    name: &str,
) -> Result<Arc<MasterKey>, NorthError> {
    server.effective_master_key()?.ok_or_else(|| {
        NorthError::Device(Box::new(DeviceError::InvalidAuthgroup {
            authgroup: name.to_owned(),
            reason: format!(
                "master key is required to encrypt authgroups ({} or {})",
                nos_devices::identifiers::MASTER_KEY_VARIABLE,
                nos_devices::identifiers::MASTER_KEY_FILE_VARIABLE
            ),
        }))
    })
}

impl Server {
    /// Shared single-flight compiled schema cache for `local-dir` device profiles.
    pub fn compiled_schema_cache(&self) -> &CompiledSchemaCache {
        &self.compiled_schemas
    }

    /// Resolves the [`SshTarget`] of `device`, supporting `Environment`, `Digits`, and
    /// `Authgroup` (`umap` -> `default-map` for `northbound_user`).
    pub(super) fn resolve_device_ssh_target(
        &self,
        device: &Device,
        northbound_user: Option<&str>,
    ) -> Result<SshTarget, NorthError> {
        let key = self.effective_master_key()?;
        let user = northbound_user.filter(|u| !u.is_empty());
        Inventory::on(&self.store)
            .resolve_ssh_target(device, key.as_deref(), user)
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    pub(super) fn local_schema_limits(&self) -> LocalSchemaLimits {
        let max_file_bytes = usize::try_from(
            self.yang_file_max_mib
                .clamp(1, 256)
                .saturating_mul(1024 * 1024),
        )
        .unwrap_or(16 * 1024 * 1024);
        let mut limits = LocalSchemaLimits {
            max_file_bytes,
            ..LocalSchemaLimits::default()
        };
        if limits.max_total_bytes < limits.max_file_bytes {
            limits.max_total_bytes = limits.max_file_bytes;
        }
        limits
    }

    pub(super) fn open_local_schema_directory(
        &self,
        device_id: &DeviceId,
        profile: &DeviceProfile,
    ) -> Result<LocalSchemaDirectory, Box<DeviceError>> {
        let local_cfg = profile.extensions.local_models.as_ref().ok_or_else(|| {
            Box::new(DeviceError::IncompatibleProfile {
                device: device_id.clone(),
                reason: format!(
                    "profile '{}' selects source local-dir without local_dir settings",
                    profile.name
                ),
            })
        })?;
        let profile_dir = self.profiles_dir.join(&profile.name);
        LocalSchemaDirectory::index(
            local_cfg,
            Some(&profile_dir),
            &self.local_models_roots,
            self.local_schema_limits(),
        )
        .map_err(|err| Box::new(DeviceError::from_connection(device_id.clone(), err)))
    }

    /// Synchronously obtains or compiles the [`YangContext`] of a `local-dir` profile (used by
    /// `obtain_or_rebuild_schema` when `fallback_get_schema` is disabled or capabilities are
    /// already known).
    pub(super) fn obtain_or_rebuild_local_dir_schema(
        &self,
        eq: &Device,
        profile: &DeviceProfile,
    ) -> Result<Arc<YangContext>, Box<DeviceError>> {
        let local_dir = self.open_local_schema_directory(&eq.id, profile)?;
        let fallback_allowed = profile
            .extensions
            .local_models
            .as_ref()
            .is_some_and(|lm| lm.fallback_get_schema);
        if fallback_allowed && eq.capabilities.is_empty() {
            self.lock_schemas().by_device.remove(&eq.id);
            return Err(Box::new(DeviceError::UnknownCapabilities {
                device: eq.id.clone(),
            }));
        }
        let announced = if eq.capabilities.is_empty() {
            None
        } else {
            Some(
                ModuleSet::from_capabilities(&eq.capabilities).map_err(|source| {
                    Box::new(DeviceError::Models {
                        device: eq.id.clone(),
                        source,
                    })
                })?,
            )
        };
        let set = local_dir
            .prepare_module_set(profile, announced.as_ref())
            .map_err(|e| Box::new(DeviceError::from_connection(eq.id.clone(), e)))?;
        let key = SharedSchemaKey::new(&profile.name, local_dir.combined_schema_digest(&set));
        let cache_fallback = fallback_allowed.then(|| self.cache.clone());
        let schema = self
            .compiled_schemas
            .get_or_compile_sync(key, move || {
                let compiled = if let Some(cache) = cache_fallback {
                    let composite = CompositeSourceModules::new(&local_dir, &cache);
                    ContextBuilder::from_set(&set, &composite)
                        .and_then(ContextBuilder::compile)
                        .map_err(ConnectionError::Schema)?
                } else {
                    ContextBuilder::from_set(&set, &local_dir)
                        .and_then(ContextBuilder::compile)
                        .map_err(ConnectionError::Schema)?
                };
                Ok(compiled)
            })
            .map_err(|e| Box::new(DeviceError::from_connection(eq.id.clone(), e)))?;
        Ok(self.record_schema(&eq.id, eq.capabilities.clone(), schema))
    }

    /// Asynchronously compiles (or reuses from [`CompiledSchemaCache`]) the [`YangContext`] for a
    /// `local-dir` device during `load-models` or `sync-from`.
    ///
    /// When `fallback_get_schema` is `false`, zero `<get-schema>` RPCs are issued on `session`.
    /// When `fallback_get_schema` is `true`, only modules absent from the local directory are
    /// downloaded via `<get-schema>`.
    pub(super) async fn load_models_from_local_dir<S: DeviceSession>(
        &self,
        device_id: &DeviceId,
        profile: &DeviceProfile,
        mut session: Option<&mut S>,
        capabilities: &[String],
    ) -> Result<Arc<YangContext>, NorthError> {
        let local_dir = self
            .open_local_schema_directory(device_id, profile)
            .map_err(NorthError::Device)?;
        let fallback_allowed = profile
            .extensions
            .local_models
            .as_ref()
            .is_some_and(|lm| lm.fallback_get_schema);
        let announced = if capabilities.is_empty() {
            None
        } else {
            Some(
                ModuleSet::from_capabilities(capabilities).map_err(|source| {
                    NorthError::Device(Box::new(DeviceError::Models {
                        device: device_id.clone(),
                        source,
                    }))
                })?,
            )
        };
        let set = local_dir
            .prepare_module_set(profile, announced.as_ref())
            .map_err(|e| {
                NorthError::Device(Box::new(DeviceError::from_connection(device_id.clone(), e)))
            })?;
        if fallback_allowed && let Some(sess) = session.as_mut() {
            let mut cache = self.cache.clone();
            cache
                .fill_missing_with_local(*sess, &set, &local_dir)
                .await
                .map_err(|e| {
                    NorthError::Device(Box::new(DeviceError::from_connection(device_id.clone(), e)))
                })?;
        }
        let key = SharedSchemaKey::new(&profile.name, local_dir.combined_schema_digest(&set));
        let cache_fallback = fallback_allowed.then(|| self.cache.clone());
        self.compiled_schemas
            .get_or_compile(key, move || {
                if let Some(cache) = cache_fallback {
                    let composite = CompositeSourceModules::new(&local_dir, &cache);
                    ContextBuilder::from_set(&set, &composite)
                        .and_then(ContextBuilder::compile)
                        .map_err(ConnectionError::Schema)
                } else {
                    ContextBuilder::from_set(&set, &local_dir)
                        .and_then(ContextBuilder::compile)
                        .map_err(ConnectionError::Schema)
                }
            })
            .await
            .map_err(|e| {
                NorthError::Device(Box::new(DeviceError::from_connection(device_id.clone(), e)))
            })
    }

    /// Probes and reconciles the SSH host key fingerprint of `id` under `policy`.
    pub async fn fetch_device_host_key(
        &self,
        id: &DeviceId,
        policy: HostKeyFetchPolicy,
        author: &str,
    ) -> Result<HostKeyFetchOutcome, NorthError> {
        let error = |e: DeviceError| NorthError::Device(Box::new(e));
        let inventory = Inventory::on(&self.store);
        let device = inventory
            .obtain(id)
            .map_err(error)?
            .ok_or_else(|| error(DeviceError::UnknownDevice { id: id.clone() }))?;
        let timeouts = match self
            .profiles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .obtain(&device.profile)
        {
            Some(profile) => {
                if adapter_settings(profile).is_some() {
                    return Err(device_cli_error(format!(
                        "{id}: a device managed through an adapter has no SSH host key"
                    )));
                }
                profile.timeouts
            }
            None => TransportTimeouts::default(),
        };
        let received = probe_host_key(&device.host, device.port, timeouts)
            .await
            .map_err(|e| error(DeviceError::from_connection(id.clone(), e)))?;
        self.reconcile_probed_host_key(&device, received, policy, author)
    }

    fn reconcile_probed_host_key(
        &self,
        device: &Device,
        received: String,
        policy: HostKeyFetchPolicy,
        author: &str,
    ) -> Result<HostKeyFetchOutcome, NorthError> {
        let error = |e: DeviceError| NorthError::Device(Box::new(e));
        let current = device.fingerprint_host.trim();
        let is_unpinned = current.is_empty() || current == FINGERPRINT_TO_RECOVER;
        if !is_unpinned && current == received {
            return Ok(HostKeyFetchOutcome::Unchanged {
                fingerprint: received,
            });
        }
        if !is_unpinned && policy == HostKeyFetchPolicy::TofuStrict {
            return Ok(HostKeyFetchOutcome::ChangedRefused {
                expected: current.to_owned(),
                received,
            });
        }
        let previous = (!is_unpinned).then(|| current.to_owned());
        let rotated = previous.is_some();
        let modification = DeviceModification {
            fingerprint_host: Some(received.clone()),
            ..DeviceModification::default()
        };
        let effective_author = if author.is_empty() {
            "nos-server"
        } else {
            author
        };
        let commit_opt = Inventory::on(&self.store)
            .modify(
                &device.id,
                modification,
                &self.profile_names(),
                effective_author,
                now(),
            )
            .map_err(error)?;
        if rotated && let Some(prev) = previous.as_deref() {
            let actor = crate::operations_j7::actor_for_author(effective_author)
                .or_else(|| crate::operations_j7::actor_for_author("nos-server"));
            if let Some(actor) = actor {
                let mut event = nos_store::audit::AuditEvent::new(
                    now(),
                    actor,
                    nos_store::audit::EventKind::Action,
                );
                event.commit = commit_opt;
                event.paths.push(nos_store::audit::TouchPath {
                    device: Some(device.id.clone()),
                    path: format!(
                        "/tailf-ncs:devices/device[name='{}']/ssh/host-fingerprint",
                        device.id
                    ),
                    operation: nos_store::audit::OperationPath::Modify,
                    value: Some(format!("{prev} -> {received}")),
                });
                event.details.push(format!(
                    "device={} previous={prev} new={received} action=host_key_rotated",
                    device.id
                ));
                event
                    .details
                    .push("event=ssh_host_fingerprint_rotated".to_owned());
                self.audit_log
                    .record(&event)
                    .map_err(|e| NorthError::Usage {
                        message: format!("cannot record host_key_rotated audit entry: {e}"),
                    })?;
            }
        }
        Ok(HostKeyFetchOutcome::Updated {
            fingerprint: received,
            previous,
            rotated,
        })
    }

    /// Probes and reconciles SSH host keys across a fleet of devices with bounded parallelism
    /// (`1..=64`, default `16`).
    pub async fn fetch_host_keys_batch(
        &self,
        devices: &[DeviceId],
        policy: HostKeyFetchPolicy,
        max_parallel: usize,
        author: &str,
    ) -> Result<Vec<HostKeyBatchItem>, NorthError> {
        let inventory = Inventory::on(&self.store);
        let targets: Vec<Device> = if devices.is_empty() {
            inventory
                .list_entries()
                .map_err(|e| NorthError::Device(Box::new(e)))?
                .into_iter()
                .filter(|dev| {
                    self.profiles
                        .read()
                        .unwrap_or_else(PoisonError::into_inner)
                        .obtain(&dev.profile)
                        .and_then(adapter_settings)
                        .is_none()
                })
                .collect()
        } else {
            let mut seen = BTreeSet::new();
            let mut selected = Vec::with_capacity(devices.len());
            for id in devices {
                if !seen.insert(id.clone()) {
                    continue;
                }
                let dev = inventory
                    .obtain(id)
                    .map_err(|e| NorthError::Device(Box::new(e)))?
                    .ok_or_else(|| {
                        NorthError::Device(Box::new(DeviceError::UnknownDevice { id: id.clone() }))
                    })?;
                selected.push(dev);
            }
            selected
        };
        let bounded = max_parallel.clamp(1, MAX_FETCH_HOST_KEYS_PARALLELISM);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(bounded));
        let mut handles = Vec::with_capacity(targets.len());
        for dev in &targets {
            let profiles_guard = self.profiles.read().unwrap_or_else(PoisonError::into_inner);
            let timeouts = profiles_guard
                .obtain(&dev.profile)
                .map(|p| p.timeouts)
                .unwrap_or_default();
            let is_adapter = profiles_guard
                .obtain(&dev.profile)
                .and_then(adapter_settings)
                .is_some();
            drop(profiles_guard);
            let host = dev.host.clone();
            let port = dev.port;
            let sem = Arc::clone(&semaphore);
            handles.push(tokio::spawn(async move {
                if is_adapter {
                    return Err("device managed through an adapter has no SSH host key".to_owned());
                }
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| "host-key probe semaphore closed unexpectedly".to_owned())?;
                probe_host_key(&host, port, timeouts)
                    .await
                    .map_err(|e| describe_failure(&e))
            }));
        }
        let mut items = Vec::with_capacity(targets.len());
        for (dev, handle) in targets.into_iter().zip(handles) {
            let probed = match handle.await {
                Ok(res) => res,
                Err(join_err) => Err(format!("probe task aborted: {join_err}")),
            };
            let outcome = match probed {
                Ok(received) => self
                    .reconcile_probed_host_key(&dev, received, policy, author)
                    .map_err(|e| describe_failure(&e)),
                Err(reason) => Err(reason),
            };
            items.push(HostKeyBatchItem {
                device: dev.id,
                outcome,
            });
        }
        Ok(items)
    }

    /// Lists all configured authgroups without reading or decrypting any secret.
    pub fn list_authgroups(&self) -> Result<Vec<AuthgroupSummary>, NorthError> {
        AuthgroupStore::on(&self.store)
            .list_summaries()
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    /// Reads the non-secret summary of a single authgroup without requiring `MasterKey`.
    pub fn get_authgroup(&self, name: &str) -> Result<Option<AuthgroupSummary>, NorthError> {
        let ag_name = AuthgroupName::new(name).map_err(|e| NorthError::Device(Box::new(e)))?;
        AuthgroupStore::on(&self.store)
            .get_summary(&ag_name)
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    /// Inserts or updates a full [`AuthgroupDefinition`] encrypted under `MasterKey`.
    pub fn upsert_authgroup_definition(
        &self,
        definition: &AuthgroupDefinition,
        author: &str,
    ) -> Result<(CommitNumber, AuthgroupSummary), NorthError> {
        let key = require_master_key_for_authgroup(self, definition.name.as_str())?;
        AuthgroupStore::on(&self.store)
            .upsert(definition, &key, author, now())
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    /// Inserts or updates either `default_map` (`umap_user == None`) or one `umap` override on an
    /// authgroup.
    pub fn upsert_authgroup_entry(
        &self,
        name: &str,
        umap_user: Option<&str>,
        entry: AuthgroupEntryInput,
        author: &str,
    ) -> Result<(CommitNumber, AuthgroupSummary), NorthError> {
        let ag_name = AuthgroupName::new(name).map_err(|e| NorthError::Device(Box::new(e)))?;
        let key = require_master_key_for_authgroup(self, ag_name.as_str())?;
        AuthgroupStore::on(&self.store)
            .upsert_entry(&ag_name, umap_user, entry, &key, author, now())
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    /// Deletes an authgroup, failing with [`DeviceError::AuthgroupInUse`] when `force == false`
    /// and inventory devices still reference it.
    pub fn delete_authgroup(
        &self,
        name: &str,
        force: bool,
        author: &str,
    ) -> Result<Option<CommitNumber>, NorthError> {
        let ag_name = AuthgroupName::new(name).map_err(|e| NorthError::Device(Box::new(e)))?;
        AuthgroupStore::on(&self.store)
            .delete(&ag_name, force, author, now())
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    /// Assigns an existing authgroup to device `id` in the inventory.
    pub fn set_device_authgroup(
        &self,
        id: &DeviceId,
        authgroup: &str,
        author: &str,
    ) -> Result<Option<CommitNumber>, NorthError> {
        let ag_name = AuthgroupName::new(authgroup).map_err(|e| NorthError::Device(Box::new(e)))?;
        let exists = AuthgroupStore::on(&self.store)
            .get_summary(&ag_name)
            .map_err(|e| NorthError::Device(Box::new(e)))?
            .is_some();
        if !exists {
            return Err(NorthError::Device(Box::new(
                DeviceError::UnknownAuthgroup {
                    authgroup: ag_name.as_str().to_owned(),
                    device: Some(id.clone()),
                },
            )));
        }
        let modification = DeviceModification {
            identifiers: Some(CredentialsSource::Authgroup(ag_name.as_str().to_owned())),
            ..DeviceModification::default()
        };
        Inventory::on(&self.store)
            .modify(id, modification, &self.profile_names(), author, now())
            .map_err(|e| NorthError::Device(Box::new(e)))
    }
}

// -------------------------------------------------------------------------------------------------
// Virtual projection & write interception for `/tailf-ncs:devices/authgroups` and
// `/tailf-ncs:devices/device[name=...]/authgroup`
// -------------------------------------------------------------------------------------------------

/// Pending candidate mutation for one authgroup entry (`default-map` or `user[name=...]`).
#[derive(Clone, Default)]
pub(super) struct PendingAuthgroupEntryEdit {
    pub(super) remote_name: Option<String>,
    pub(super) remote_password: Option<SecretBuffer>,
    pub(super) remote_secondary_password: Option<SecretBuffer>,
    pub(super) ssh_private_key_pem: Option<SecretBuffer>,
    pub(super) ssh_passphrase: Option<SecretBuffer>,
}

impl PendingAuthgroupEntryEdit {
    fn is_empty(&self) -> bool {
        self.remote_name.is_none()
            && self.remote_password.is_none()
            && self.remote_secondary_password.is_none()
            && self.ssh_private_key_pem.is_none()
            && self.ssh_passphrase.is_none()
    }

    fn merge_from(&mut self, newer: Self) {
        if let Some(v) = newer.remote_name {
            self.remote_name = Some(v);
        }
        if let Some(v) = newer.remote_password {
            self.remote_password = Some(v);
        }
        if let Some(v) = newer.remote_secondary_password {
            self.remote_secondary_password = Some(v);
        }
        if let Some(v) = newer.ssh_private_key_pem {
            self.ssh_private_key_pem = Some(v);
        }
        if let Some(v) = newer.ssh_passphrase {
            self.ssh_passphrase = Some(v);
        }
    }

    fn into_entry_input(self, group: &str) -> Result<AuthgroupEntryInput, NorthError> {
        let remote_name = self.remote_name.ok_or_else(|| {
            NorthError::Device(Box::new(DeviceError::InvalidAuthgroup {
                authgroup: group.to_owned(),
                reason: "remote-name is required for an authgroup entry".to_owned(),
            }))
        })?;
        Ok(AuthgroupEntryInput {
            remote_name,
            remote_password: self.remote_password,
            remote_secondary_password: self.remote_secondary_password,
            ssh_private_key_pem: self.ssh_private_key_pem,
            ssh_passphrase: self.ssh_passphrase,
        })
    }

    fn masked_preview(&self) -> String {
        let mut parts = Vec::new();
        if let Some(name) = &self.remote_name {
            parts.push(format!("remote-name={name}"));
        }
        if self.remote_password.is_some() {
            parts.push(format!("remote-password={MASK}"));
        }
        if self.remote_secondary_password.is_some() {
            parts.push(format!("remote-secondary-password={MASK}"));
        }
        if self.ssh_private_key_pem.is_some() {
            parts.push(format!("private-key={MASK}"));
        }
        if self.ssh_passphrase.is_some() {
            parts.push(format!("passphrase={MASK}"));
        }
        parts.join(" ")
    }
}

/// Pending candidate mutation for one authgroup.
#[derive(Clone, Default)]
pub(super) struct PendingAuthgroupEdit {
    pub(super) deleted: bool,
    pub(super) default_map: Option<PendingAuthgroupEntryEdit>,
    pub(super) umap: BTreeMap<String, PendingAuthgroupEntryEdit>,
}

/// Ephemeral candidate state for intercepted onboarding edits (never stored in `DataTree`).
#[derive(Clone, Default)]
pub(super) struct OnboardingCandidateState {
    pub(super) authgroups: BTreeMap<String, PendingAuthgroupEdit>,
    pub(super) device_authgroups: BTreeMap<DeviceId, String>,
}

impl OnboardingCandidateState {
    pub(super) fn is_empty(&self) -> bool {
        self.authgroups.is_empty() && self.device_authgroups.is_empty()
    }

    fn absorb(&mut self, delta: OnboardingCandidateState) {
        for (name, edit) in delta.authgroups {
            if edit.deleted {
                self.authgroups.insert(
                    name,
                    PendingAuthgroupEdit {
                        deleted: true,
                        default_map: None,
                        umap: BTreeMap::new(),
                    },
                );
                continue;
            }
            let target = self.authgroups.entry(name).or_default();
            target.deleted = false;
            if let Some(def_edit) = edit.default_map {
                match target.default_map.as_mut() {
                    Some(existing) => existing.merge_from(def_edit),
                    None => target.default_map = Some(def_edit),
                }
            }
            for (local_user, u_edit) in edit.umap {
                target
                    .umap
                    .entry(local_user)
                    .and_modify(|existing| existing.merge_from(u_edit.clone()))
                    .or_insert(u_edit);
            }
        }
        for (dev, ag) in delta.device_authgroups {
            self.device_authgroups.insert(dev, ag);
        }
    }
}

/// Planned onboarding write handed out as a synthetic `NorthPlan`.
#[derive(Clone)]
pub(super) struct OnboardingPlan {
    pub(super) edits: OnboardingCandidateState,
    pub(super) from_candidate: bool,
}

fn is_devices_step(step: Option<&Step>) -> bool {
    step.is_some_and(|step| {
        step.name == "devices" && matches!(step.module.as_deref(), None | Some("tailf-ncs" | "ncs"))
    })
}

fn key_from_step(step: &Step, key_name: &str) -> Option<String> {
    match &step.predicate {
        Predicate::Keys(keys) => keys
            .iter()
            .find(|(k, _)| k == key_name)
            .map(|(_, v)| v.clone()),
        _ => None,
    }
}

fn apply_entry_leaf(
    entry: &mut PendingAuthgroupEntryEdit,
    leaf_name: &str,
    value: Option<&DataValue>,
) -> bool {
    let Some(val) = value else {
        return false;
    };
    let text = val.canonical_form();
    match leaf_name {
        "remote-name" => {
            entry.remote_name = Some(text);
            true
        }
        "remote-password" => {
            entry.remote_password = Some(SecretBuffer::new(text));
            true
        }
        "remote-secondary-password" => {
            entry.remote_secondary_password = Some(SecretBuffer::new(text));
            true
        }
        "private-key" | "ssh-private-key" => {
            entry.ssh_private_key_pem = Some(SecretBuffer::new(text));
            true
        }
        "passphrase" | "ssh-passphrase" => {
            entry.ssh_passphrase = Some(SecretBuffer::new(text));
            true
        }
        _ => false,
    }
}

fn project_entry_summary(
    tree: &mut DataTree,
    base_path: &str,
    schema_base: &str,
    summary: &AuthgroupEntrySummary,
) -> Result<(), NorthError> {
    let define = |tree: &mut DataTree, suffix: &str, val: &str| -> Result<(), NorthError> {
        let full = format!("{base_path}/{suffix}");
        let schema_path = format!("{schema_base}/{suffix}");
        if let Ok(path) = DataPath::parse(&full)
            && tree.schema().node(&schema_path).is_ok()
        {
            tree.define_text(&path, val)
                .map_err(|e| NorthError::Data(Box::new(e)))?;
        }
        Ok(())
    };
    define(tree, "remote-name", &summary.remote_name)?;
    define(
        tree,
        "password-configured",
        if summary.has_password {
            "true"
        } else {
            "false"
        },
    )?;
    define(
        tree,
        "secondary-password-configured",
        if summary.has_secondary_password {
            "true"
        } else {
            "false"
        },
    )?;
    define(
        tree,
        "ssh-key-configured",
        if summary.has_ssh_key { "true" } else { "false" },
    )?;
    if let Some(algo) = summary.ssh_key_algorithm.as_deref() {
        define(tree, "ssh-key-algorithm", algo)?;
    }
    if let Some(fp) = summary.ssh_public_key_fingerprint.as_deref() {
        define(tree, "ssh-key-fingerprint", fp)?;
    }
    Ok(())
}

impl ServerCore {
    /// Returns the projected `authgroup` leaf value for `device` (`"default"` for legacy Tag 1 /
    /// Tag 2 records, or the configured authgroup name for Tag 3 records and pending candidate
    /// edits).
    pub(super) fn projected_device_authgroup(&self, device: &Device, candidate: bool) -> String {
        if candidate
            && let Some(pending) = self
                .onboarding_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .device_authgroups
                .get(&device.id)
                .cloned()
        {
            return pending;
        }
        match &device.identifiers {
            CredentialsSource::Authgroup(name) => name.clone(),
            CredentialsSource::Environment { .. } | CredentialsSource::Digits(_) => {
                "default".to_owned()
            }
        }
    }

    /// Projects `/tailf-ncs:devices/authgroups` dynamically from [`AuthgroupStore::list_summaries`]
    /// (plus non-secret candidate metadata when `candidate == true`). Secret leaves are never
    /// populated in `tree` and `MasterKey` is never touched.
    pub(super) fn project_authgroups_into(
        &self,
        tree: &mut DataTree,
        candidate: bool,
    ) -> Result<(), NorthError> {
        if self
            .schema_server
            .node("/tailf-ncs:devices/authgroups/group")
            .is_err()
        {
            return Ok(());
        }
        let mut summaries: BTreeMap<String, AuthgroupSummary> = self
            .server
            .list_authgroups()?
            .into_iter()
            .map(|s| (s.name.as_str().to_owned(), s))
            .collect();
        if candidate {
            let pending = self
                .onboarding_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            for (name, edit) in pending.authgroups {
                if edit.deleted {
                    summaries.remove(&name);
                    continue;
                }
                let Ok(ag_name) = AuthgroupName::new(&name) else {
                    continue;
                };
                let entry = summaries
                    .entry(name.clone())
                    .or_insert_with(|| AuthgroupSummary {
                        name: ag_name,
                        default_map: None,
                        umap: BTreeMap::new(),
                    });
                if let Some(def_edit) = &edit.default_map {
                    let base = entry
                        .default_map
                        .get_or_insert_with(|| AuthgroupEntrySummary {
                            remote_name: def_edit.remote_name.clone().unwrap_or_default(),
                            has_password: false,
                            has_secondary_password: false,
                            has_ssh_key: false,
                            has_ssh_passphrase: false,
                            ssh_key_algorithm: None,
                            ssh_public_key_fingerprint: None,
                        });
                    if let Some(rn) = &def_edit.remote_name {
                        base.remote_name = rn.clone();
                    }
                    base.has_password |= def_edit.remote_password.is_some();
                    base.has_secondary_password |= def_edit.remote_secondary_password.is_some();
                    base.has_ssh_key |= def_edit.ssh_private_key_pem.is_some();
                    base.has_ssh_passphrase |= def_edit.ssh_passphrase.is_some();
                }
                for (u_local, u_edit) in &edit.umap {
                    let base = entry.umap.entry(u_local.clone()).or_insert_with(|| {
                        AuthgroupEntrySummary {
                            remote_name: u_edit.remote_name.clone().unwrap_or_default(),
                            has_password: false,
                            has_secondary_password: false,
                            has_ssh_key: false,
                            has_ssh_passphrase: false,
                            ssh_key_algorithm: None,
                            ssh_public_key_fingerprint: None,
                        }
                    });
                    if let Some(rn) = &u_edit.remote_name {
                        base.remote_name = rn.clone();
                    }
                    base.has_password |= u_edit.remote_password.is_some();
                    base.has_secondary_password |= u_edit.remote_secondary_password.is_some();
                    base.has_ssh_key |= u_edit.ssh_private_key_pem.is_some();
                    base.has_ssh_passphrase |= u_edit.ssh_passphrase.is_some();
                }
            }
        }
        for (name, summary) in summaries {
            let group_base = format!("/tailf-ncs:devices/authgroups/group[name='{name}']");
            if let Ok(name_path) = DataPath::parse(&format!("{group_base}/name")) {
                tree.define_text(&name_path, &name)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
            if let Some(def) = &summary.default_map {
                project_entry_summary(
                    tree,
                    &format!("{group_base}/default-map"),
                    "/tailf-ncs:devices/authgroups/group/default-map",
                    def,
                )?;
            }
            for (local_user, u_summary) in &summary.umap {
                let user_base = format!("{group_base}/user[name='{local_user}']");
                if let Ok(user_name_path) = DataPath::parse(&format!("{user_base}/name")) {
                    tree.define_text(&user_name_path, local_user)
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
                project_entry_summary(
                    tree,
                    &user_base,
                    "/tailf-ncs:devices/authgroups/group/user",
                    u_summary,
                )?;
            }
        }
        Ok(())
    }

    /// Intercepts and strips edits targeting `/tailf-ncs:devices/authgroups` or
    /// `/tailf-ncs:devices/device[name=...]/authgroup` from `edition` before any node can enter
    /// `server_candidate` or `DataTree`.
    pub(super) fn split_onboarding_edition(
        &self,
        edition: &Edition,
    ) -> Result<(OnboardingCandidateState, Option<Edition>), NorthError> {
        let mut extracted = OnboardingCandidateState::default();
        let mut remaining_roots = Vec::new();
        for root in &edition.roots {
            if !is_devices_step(root.path.steps().first()) {
                remaining_roots.push(root.clone());
                continue;
            }
            let mut remaining_children = Vec::new();
            for child in &root.children {
                if self.extract_authgroups_node(child, &mut extracted)? {
                    continue;
                }
                if let Some((dev_id, ag_name, leftover_device_node)) =
                    self.extract_device_authgroup_node(child)?
                {
                    extracted.device_authgroups.insert(dev_id, ag_name);
                    if let Some(leftover) = leftover_device_node {
                        remaining_children.push(leftover);
                    }
                    continue;
                }
                remaining_children.push(child.clone());
            }
            if !remaining_children.is_empty() {
                let mut kept = root.clone();
                kept.children = remaining_children;
                remaining_roots.push(kept);
            }
        }
        let remaining = (!remaining_roots.is_empty()).then(|| Edition {
            schema: Arc::clone(&edition.schema),
            roots: remaining_roots,
        });
        Ok((extracted, remaining))
    }

    fn extract_authgroups_node(
        &self,
        node: &NodeEdition,
        out: &mut OnboardingCandidateState,
    ) -> Result<bool, NorthError> {
        let Some(step) = node.path.steps().get(1) else {
            return Ok(false);
        };
        if step.name != "authgroups" {
            return Ok(false);
        }
        for group_node in &node.children {
            let Some(group_step) = group_node.path.steps().get(2) else {
                continue;
            };
            if group_step.name != "group" {
                continue;
            }
            let group_name = key_from_step(group_step, "name")
                .or_else(|| {
                    group_node.children.iter().find_map(|c| {
                        (c.path.steps().last().map(|s| s.name.as_str()) == Some("name"))
                            .then(|| c.value.as_ref().map(DataValue::canonical_form))
                            .flatten()
                    })
                })
                .ok_or_else(|| NorthError::Usage {
                    message: "authgroup entry is missing its 'name' key".to_owned(),
                })?;
            let validated_name =
                AuthgroupName::new(&group_name).map_err(|e| NorthError::Device(Box::new(e)))?;
            if matches!(
                group_node.operation,
                Some(OperationKind::Erasure | OperationKind::Removal)
            ) {
                out.authgroups.insert(
                    validated_name.as_str().to_owned(),
                    PendingAuthgroupEdit {
                        deleted: true,
                        default_map: None,
                        umap: BTreeMap::new(),
                    },
                );
                continue;
            }
            let group_edit = out
                .authgroups
                .entry(validated_name.as_str().to_owned())
                .or_default();
            group_edit.deleted = false;
            for child in &group_node.children {
                let Some(last) = child.path.steps().last() else {
                    continue;
                };
                match last.name.as_str() {
                    "name" | "umap" => {}
                    "default-map" => {
                        let mut def = group_edit.default_map.take().unwrap_or_default();
                        for leaf in &child.children {
                            if let Some(leaf_step) = leaf.path.steps().last() {
                                let _ = apply_entry_leaf(
                                    &mut def,
                                    &leaf_step.name,
                                    leaf.value.as_ref(),
                                );
                            }
                        }
                        if !def.is_empty() {
                            group_edit.default_map = Some(def);
                        }
                    }
                    "user" => {
                        let local_user = key_from_step(last, "name")
                            .or_else(|| {
                                child.children.iter().find_map(|c| {
                                    (c.path.steps().last().map(|s| s.name.as_str()) == Some("name"))
                                        .then(|| c.value.as_ref().map(DataValue::canonical_form))
                                        .flatten()
                                })
                            })
                            .ok_or_else(|| NorthError::Usage {
                                message: "authgroup user entry is missing its 'name' key"
                                    .to_owned(),
                            })?;
                        let mut u_edit = group_edit.umap.remove(&local_user).unwrap_or_default();
                        for leaf in &child.children {
                            if let Some(leaf_step) = leaf.path.steps().last() {
                                let _ = apply_entry_leaf(
                                    &mut u_edit,
                                    &leaf_step.name,
                                    leaf.value.as_ref(),
                                );
                            }
                        }
                        if !u_edit.is_empty() {
                            group_edit.umap.insert(local_user, u_edit);
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(true)
    }

    fn extract_device_authgroup_node(
        &self,
        device_node: &NodeEdition,
    ) -> Result<Option<(DeviceId, String, Option<NodeEdition>)>, NorthError> {
        let Some(step) = device_node.path.steps().get(1) else {
            return Ok(None);
        };
        if step.name != "device"
            || matches!(
                device_node.operation,
                Some(OperationKind::Erasure | OperationKind::Removal)
            )
        {
            return Ok(None);
        }
        let Some(dev_name) = key_from_step(step, "name") else {
            return Ok(None);
        };
        let mut authgroup_val: Option<String> = None;
        let mut other_children = Vec::new();
        for child in &device_node.children {
            let Some(last) = child.path.steps().last() else {
                other_children.push(child.clone());
                continue;
            };
            if last.name == "authgroup" {
                if let Some(val) = &child.value {
                    let raw = val.canonical_form();
                    let ag_name =
                        AuthgroupName::new(&raw).map_err(|e| NorthError::Device(Box::new(e)))?;
                    authgroup_val = Some(ag_name.as_str().to_owned());
                }
            } else {
                other_children.push(child.clone());
            }
        }
        let Some(ag) = authgroup_val else {
            return Ok(None);
        };
        let id = DeviceId::new(&dev_name).map_err(|e| NorthError::Storage(Box::new(e)))?;
        let exists = Inventory::on(&self.server.store)
            .obtain(&id)
            .map_err(|e| NorthError::Device(Box::new(e)))?
            .is_some();
        if !exists {
            return Err(NorthError::Device(Box::new(DeviceError::UnknownDevice {
                id,
            })));
        }
        let has_non_key_other = other_children
            .iter()
            .any(|c| c.path.steps().last().map(|s| s.name.as_str()) != Some("name"));
        let leftover = has_non_key_other.then(|| {
            let mut copy = device_node.clone();
            copy.children = other_children;
            copy
        });
        Ok(Some((id, ag, leftover)))
    }

    /// Extracts onboarding writes from a full wanted `DataTree` (used by RESTCONF PUT/PATCH/DELETE
    /// targeting `/tailf-ncs:devices/authgroups` or `/tailf-ncs:devices/device=<id>/authgroup`).
    pub(super) async fn extract_onboarding_wanted(
        &self,
        wanted: &DataTree,
    ) -> Result<Option<OnboardingCandidateState>, NorthError> {
        let touches_devices = wanted
            .roots()
            .into_iter()
            .any(|root| is_devices_step(root.path().steps().first()));
        if !touches_devices {
            return Ok(None);
        }
        let devices_target = NorthboundTarget::Server(
            DataPath::parse("/tailf-ncs:devices").map_err(|e| NorthError::Data(Box::new(e)))?,
        );
        let mut current = self.read_server_tree().await?;
        self.add_devices_container(&mut current, &devices_target, false)
            .await?;
        let diff =
            nos_data::diff::diff(&current, wanted).map_err(|e| NorthError::Data(Box::new(e)))?;
        if diff.is_empty() {
            return Ok(None);
        }
        let edition = diff.in_revision(nos_data::merge::Deletion::Delete);
        let (extracted, remaining) = self.split_onboarding_edition(&edition)?;
        if extracted.is_empty() || remaining.is_some() {
            return Ok(None);
        }
        Ok(Some(extracted))
    }

    pub(super) fn absorb_onboarding_candidate(&self, delta: OnboardingCandidateState) {
        self.onboarding_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .absorb(delta);
    }

    pub(super) fn pending_onboarding_candidate(&self) -> OnboardingCandidateState {
        self.onboarding_candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(super) fn register_onboarding_plan(
        &self,
        edits: OnboardingCandidateState,
        from_candidate: bool,
    ) -> Result<NorthPlan, NorthError> {
        let mut material = Vec::from(&b"nos-onboarding-plan-v1\0"[..]);
        for (group, g_edit) in &edits.authgroups {
            material.extend_from_slice(group.as_bytes());
            material.push(u8::from(g_edit.deleted));
            if let Some(def) = &g_edit.default_map {
                material.extend_from_slice(def.masked_preview().as_bytes());
            }
            for (u, u_edit) in &g_edit.umap {
                material.extend_from_slice(u.as_bytes());
                material.extend_from_slice(u_edit.masked_preview().as_bytes());
            }
        }
        for (dev, ag) in &edits.device_authgroups {
            material.extend_from_slice(dev.as_str().as_bytes());
            material.extend_from_slice(ag.as_bytes());
        }
        let fingerprint =
            PlanFingerprint::from_bytes(nos_connect::local_schemas::sha256_digest(&material));
        let schema = Arc::clone(&self.schema_server);
        let empty_tree = DataTree::new(Arc::clone(&schema));
        let difference = nos_data::diff::diff(&empty_tree, &empty_tree)
            .map_err(|e| NorthError::Data(Box::new(e)))?;
        let id = nos_txn::tracked::IdTransaction::new();
        let first_device = edits
            .device_authgroups
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| {
                DeviceId::new("server-authgroups").unwrap_or_else(|_| {
                    // Static valid fallback identifier.
                    unreachable!("'server-authgroups' is a valid DeviceId")
                })
            });
        let devices: Vec<DeviceId> = edits.device_authgroups.keys().cloned().collect();
        let plan = Plan {
            id,
            device: first_device,
            version_base: CommitNumber(0),
            target: nos_data::tree::IdDatastore::Running,
            difference,
            desired: empty_tree,
            revision_sent: Edition::new_value(schema.clone()),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint,
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: schema.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        };
        let mut lines = Vec::new();
        for (group, g_edit) in &edits.authgroups {
            if g_edit.deleted {
                lines.push(format!("authgroup {group}: delete\n"));
                continue;
            }
            if let Some(def) = &g_edit.default_map {
                lines.push(format!(
                    "authgroup {group} default-map: {}\n",
                    def.masked_preview()
                ));
            }
            for (u_local, u_edit) in &g_edit.umap {
                lines.push(format!(
                    "authgroup {group} user {u_local}: {}\n",
                    u_edit.masked_preview()
                ));
            }
        }
        for (dev, ag) in &edits.device_authgroups {
            lines.push(format!("device {dev}: authgroup -> {ag}\n"));
        }
        let plan_text = if lines.is_empty() {
            "no onboarding changes\n".to_owned()
        } else {
            lines.concat()
        };
        self.candidate_plan_texts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, plan_text);
        let empty = edits.is_empty();
        self.onboarding_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                OnboardingPlan {
                    edits,
                    from_candidate,
                },
            );
        Ok(NorthPlan {
            plan,
            fingerprint,
            devices,
            empty,
        })
    }

    pub(super) fn take_onboarding_plan(
        &self,
        id: &nos_txn::tracked::IdTransaction,
        keep: bool,
    ) -> Option<OnboardingPlan> {
        let mut guard = self
            .onboarding_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if keep {
            guard.get(id).cloned()
        } else {
            guard.remove(id)
        }
    }

    pub(super) fn apply_onboarding_plan(
        &self,
        plan_id: nos_txn::tracked::IdTransaction,
        onboarding_plan: OnboardingPlan,
        identity: &Identity,
        options: &NorthCommitOptions,
    ) -> Result<NorthboundCommitResult, NorthError> {
        if options.without_effect {
            let plan_text = self
                .candidate_plan_texts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&plan_id)
                .cloned();
            return Ok(NorthboundCommitResult {
                transaction: plan_id,
                queue_id: None,
                version: None,
                plan_text,
            });
        }
        let mut last_version = None;
        // Apply authgroup creations/updates before binding devices so a single commit batch can
        // define an authgroup and attach devices to it, and apply authgroup deletions after device
        // rebindings.
        let mut deletions = Vec::new();
        for (group, g_edit) in onboarding_plan.edits.authgroups {
            if g_edit.deleted {
                deletions.push(group);
                continue;
            }
            if let Some(def_edit) = g_edit.default_map {
                let entry = def_edit.into_entry_input(&group)?;
                let (ver, _) =
                    self.server
                        .upsert_authgroup_entry(&group, None, entry, &identity.name)?;
                last_version = Some(ver);
            }
            for (local_user, u_edit) in g_edit.umap {
                let entry = u_edit.into_entry_input(&group)?;
                let (ver, _) = self.server.upsert_authgroup_entry(
                    &group,
                    Some(&local_user),
                    entry,
                    &identity.name,
                )?;
                last_version = Some(ver);
            }
        }
        for (dev_id, ag_name) in onboarding_plan.edits.device_authgroups {
            if let Some(ver) =
                self.server
                    .set_device_authgroup(&dev_id, &ag_name, &identity.name)?
            {
                last_version = Some(ver);
            }
        }
        for group in deletions {
            if let Some(ver) = self
                .server
                .delete_authgroup(&group, false, &identity.name)?
            {
                last_version = Some(ver);
            }
        }
        if onboarding_plan.from_candidate {
            *self
                .onboarding_candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = OnboardingCandidateState::default();
        }
        self.candidate_plan_texts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&plan_id);
        Ok(NorthboundCommitResult {
            transaction: plan_id,
            queue_id: None,
            version: last_version,
            plan_text: None,
        })
    }

    // ---------------------------------------------------------------------------------------------
    // Northbound RPCs (`nos-onboarding`) and `tailf-ncs` SSH host-key actions
    // ---------------------------------------------------------------------------------------------

    fn authorize_onboarding_rpc(
        &self,
        identity: &Identity,
        rpc_name: &str,
        mutating: bool,
        target_path: &str,
    ) -> Result<(), NorthError> {
        if let Some(nacm) = &self.nacm_equipements {
            nacm.authorize_rpc(identity, "nos-onboarding", rpc_name, mutating)
                .inspect_err(|_| self.observe_nacm_listener(identity))?;
        }
        let path = DataPath::parse(target_path).map_err(|e| NorthError::Data(Box::new(e)))?;
        let target = NorthboundTarget::Server(path);
        let action = if mutating {
            AccessAction::Write
        } else {
            AccessAction::Read
        };
        nos_north::tls::Core::authorize(self, identity, action, &target)
    }

    /// Executes `nos-onboarding` RPCs and `tailf-ncs` `fetch-host-keys` / `fetch-ssh-host-keys`
    /// actions, returning `Ok(None)` when `entry` is unrelated to onboarding.
    pub(super) async fn try_execute_onboarding_operation(
        &self,
        identity: &Identity,
        device_ctx: Option<&DeviceId>,
        op_module: Option<&str>,
        op_name: &str,
        entry: &OperationTree,
    ) -> Result<Option<Option<OperationTree>>, NorthError> {
        let is_nos_onboarding = matches!(op_module, None | Some("nos-onboarding"))
            && matches!(
                op_name,
                "device-fetch-host-keys"
                    | "devices-fetch-host-keys"
                    | "authgroup-upsert"
                    | "authgroup-delete"
                    | "authgroup-list"
                    | "device-set-authgroup"
            );
        let is_ncs_host_key_action = matches!(op_name, "fetch-host-keys" | "fetch-ssh-host-keys");
        if !is_nos_onboarding && !is_ncs_host_key_action {
            return Ok(None);
        }

        match op_name {
            "device-fetch-host-keys" | "fetch-host-keys" => {
                let id = match device_ctx {
                    Some(dev) => dev.clone(),
                    None => {
                        let raw = first_text_input(entry, "device").ok_or_else(|| {
                            unconnected_operation_error("fetch-host-keys requires a target device")
                        })?;
                        DeviceId::new(&raw).map_err(|e| NorthError::Usage {
                            message: format!("invalid device identifier: {e}"),
                        })?
                    }
                };
                if is_nos_onboarding {
                    self.authorize_onboarding_rpc(
                        identity,
                        op_name,
                        true,
                        &format!("/tailf-ncs:devices/device[name='{id}']"),
                    )?;
                } else {
                    let dev_target = NorthboundTarget::Device {
                        id: id.clone(),
                        path: DataPath::root(),
                    };
                    nos_north::tls::Core::authorize(
                        self,
                        identity,
                        AccessAction::Write,
                        &dev_target,
                    )?;
                }
                self.keep_cluster_write()?;
                let replace = bool_input(entry, "replace").unwrap_or(false);
                let policy = HostKeyFetchPolicy::from_replace(replace);
                let result_leaf = if op_name == "fetch-host-keys" {
                    "fetch-result"
                } else {
                    "result"
                };
                let output = match self
                    .server
                    .fetch_device_host_key(&id, policy, &identity.name)
                    .await
                {
                    Ok(outcome) => build_single_host_key_output(entry, result_leaf, &outcome)?,
                    Err(err) => {
                        build_failed_host_key_output(entry, result_leaf, &describe_failure(&err))?
                    }
                };
                Ok(Some(output))
            }
            "devices-fetch-host-keys" | "fetch-ssh-host-keys" => {
                if is_nos_onboarding {
                    self.authorize_onboarding_rpc(identity, op_name, true, "/tailf-ncs:devices")?;
                } else {
                    let target = NorthboundTarget::Server(
                        DataPath::parse("/tailf-ncs:devices")
                            .map_err(|e| NorthError::Data(Box::new(e)))?,
                    );
                    nos_north::tls::Core::authorize(self, identity, AccessAction::Write, &target)?;
                }
                self.keep_cluster_write()?;
                let devices = operation_values(entry, "device")
                    .into_iter()
                    .map(|val| {
                        DeviceId::new(&val.canonical_form()).map_err(|e| NorthError::Usage {
                            message: format!("invalid device identifier: {e}"),
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let replace = bool_input(entry, "replace").unwrap_or(false);
                let max_parallel = u64_input(entry, "max-parallel")
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(DEFAULT_FETCH_HOST_KEYS_PARALLELISM);
                let batch = self
                    .server
                    .fetch_host_keys_batch(
                        &devices,
                        HostKeyFetchPolicy::from_replace(replace),
                        max_parallel,
                        &identity.name,
                    )
                    .await?;
                Ok(Some(build_batch_host_key_output(entry, &batch)?))
            }
            "authgroup-upsert" => {
                self.authorize_onboarding_rpc(
                    identity,
                    op_name,
                    true,
                    "/tailf-ncs:devices/authgroups",
                )?;
                self.keep_cluster_write()?;
                let name = first_text_input(entry, "name").ok_or_else(|| NorthError::Usage {
                    message: "authgroup-upsert requires 'name'".to_owned(),
                })?;
                let remote_name =
                    first_text_input(entry, "remote-name").ok_or_else(|| NorthError::Usage {
                        message: "authgroup-upsert requires 'remote-name'".to_owned(),
                    })?;
                let umap_user = first_text_input(entry, "umap-user");
                let input_entry = AuthgroupEntryInput {
                    remote_name,
                    remote_password: first_text_input(entry, "remote-password")
                        .map(SecretBuffer::new),
                    remote_secondary_password: first_text_input(entry, "remote-secondary-password")
                        .map(SecretBuffer::new),
                    ssh_private_key_pem: first_text_input(entry, "ssh-private-key")
                        .map(SecretBuffer::new),
                    ssh_passphrase: first_text_input(entry, "ssh-passphrase")
                        .map(SecretBuffer::new),
                };
                let (commit, summary) = self.server.upsert_authgroup_entry(
                    &name,
                    umap_user.as_deref(),
                    input_entry,
                    &identity.name,
                )?;
                let entry_summary = match umap_user.as_deref() {
                    Some(u) => summary.umap.get(u),
                    None => summary.default_map.as_ref(),
                };
                let fp = entry_summary.and_then(|s| s.ssh_public_key_fingerprint.as_deref());
                Ok(Some(build_authgroup_upsert_output(
                    entry,
                    summary.name.as_str(),
                    commit.0,
                    fp,
                )?))
            }
            "authgroup-delete" => {
                self.authorize_onboarding_rpc(
                    identity,
                    op_name,
                    true,
                    "/tailf-ncs:devices/authgroups",
                )?;
                self.keep_cluster_write()?;
                let name = first_text_input(entry, "name").ok_or_else(|| NorthError::Usage {
                    message: "authgroup-delete requires 'name'".to_owned(),
                })?;
                let force = bool_input(entry, "force").unwrap_or(false);
                let deleted_commit = self.server.delete_authgroup(&name, force, &identity.name)?;
                Ok(Some(build_authgroup_delete_output(entry, deleted_commit)?))
            }
            "authgroup-list" => {
                self.authorize_onboarding_rpc(
                    identity,
                    op_name,
                    false,
                    "/tailf-ncs:devices/authgroups",
                )?;
                let summaries = self.server.list_authgroups()?;
                Ok(Some(build_authgroup_list_output(entry, &summaries)?))
            }
            "device-set-authgroup" => {
                let raw_dev =
                    first_text_input(entry, "device").ok_or_else(|| NorthError::Usage {
                        message: "device-set-authgroup requires 'device'".to_owned(),
                    })?;
                let id = DeviceId::new(&raw_dev).map_err(|e| NorthError::Usage {
                    message: format!("invalid device identifier: {e}"),
                })?;
                self.authorize_onboarding_rpc(
                    identity,
                    op_name,
                    true,
                    &format!("/tailf-ncs:devices/device[name='{id}']"),
                )?;
                self.keep_cluster_write()?;
                let ag = first_text_input(entry, "authgroup").ok_or_else(|| NorthError::Usage {
                    message: "device-set-authgroup requires 'authgroup'".to_owned(),
                })?;
                let commit = self.server.set_device_authgroup(&id, &ag, &identity.name)?;
                Ok(Some(build_device_set_authgroup_output(entry, commit)?))
            }
            _ => Ok(None),
        }
    }
}

fn first_text_input(entry: &OperationTree, leaf: &str) -> Option<String> {
    operation_values(entry, leaf)
        .into_iter()
        .next()
        .map(|v| v.canonical_form())
}

fn bool_input(entry: &OperationTree, leaf: &str) -> Option<bool> {
    operation_values(entry, leaf)
        .into_iter()
        .next()
        .and_then(|v| match v {
            DataValue::Boolean(b) => Some(b),
            other => match other.canonical_form().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
        })
}

fn u64_input(entry: &OperationTree, leaf: &str) -> Option<u64> {
    operation_values(entry, leaf)
        .into_iter()
        .next()
        .and_then(|v| v.canonical_form().parse::<u64>().ok())
}

fn resolve_operation_output<'a>(
    entry: &'a OperationTree,
) -> Option<nos_yang::schema::NodeSchema<'a>> {
    let schema_path = DataPath::from_steps(
        entry
            .operation
            .steps()
            .iter()
            .map(|step| Step::new_value(step.module.as_deref(), &step.name, Predicate::NoneValue))
            .collect(),
    );
    let op_node = entry.schema.node(&schema_path.to_string()).ok()?;
    op_node
        .children()
        .into_iter()
        .find(|node| node.kind() == NodeKind::Output)
}

fn push_leaf_if_present(
    output: nos_yang::schema::NodeSchema<'_>,
    nodes: &mut Vec<NodeOperation>,
    name: &str,
    lexical: &str,
) -> Result<(), NorthError> {
    let Some(leaf) = output
        .children()
        .into_iter()
        .find(|n| n.name() == name && n.kind() == NodeKind::Leaf)
    else {
        return Ok(());
    };
    let val = DataValue::from_lexical(leaf, lexical).map_err(|e| NorthError::Data(Box::new(e)))?;
    nodes.push(NodeOperation::Leaf {
        node: leaf.id(),
        value: val,
    });
    Ok(())
}

fn build_single_host_key_output(
    entry: &OperationTree,
    result_leaf: &str,
    outcome: &HostKeyFetchOutcome,
) -> Result<Option<OperationTree>, NorthError> {
    let Some(output) = resolve_operation_output(entry) else {
        return Ok(None);
    };
    let mut nodes = Vec::new();
    push_leaf_if_present(output, &mut nodes, result_leaf, outcome.yang_label())?;
    match outcome {
        HostKeyFetchOutcome::Updated {
            fingerprint,
            previous,
            rotated,
        } => {
            push_leaf_if_present(output, &mut nodes, "fingerprint", fingerprint)?;
            if let Some(prev) = previous.as_deref() {
                push_leaf_if_present(output, &mut nodes, "previous-fingerprint", prev)?;
            }
            push_leaf_if_present(
                output,
                &mut nodes,
                "info",
                if *rotated {
                    "host key rotated"
                } else {
                    "host key recorded (TOFU)"
                },
            )?;
        }
        HostKeyFetchOutcome::Unchanged { fingerprint } => {
            push_leaf_if_present(output, &mut nodes, "fingerprint", fingerprint)?;
            push_leaf_if_present(output, &mut nodes, "info", "host key unchanged")?;
        }
        HostKeyFetchOutcome::ChangedRefused { expected, received } => {
            push_leaf_if_present(output, &mut nodes, "fingerprint", received)?;
            push_leaf_if_present(output, &mut nodes, "previous-fingerprint", expected)?;
            push_leaf_if_present(
                output,
                &mut nodes,
                "info",
                "remote host key changed; rerun with replace=true to rotate",
            )?;
        }
    }
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes,
    }))
}

fn build_failed_host_key_output(
    entry: &OperationTree,
    result_leaf: &str,
    reason: &str,
) -> Result<Option<OperationTree>, NorthError> {
    let Some(output) = resolve_operation_output(entry) else {
        return Ok(None);
    };
    let mut nodes = Vec::new();
    push_leaf_if_present(output, &mut nodes, result_leaf, "failed")?;
    push_leaf_if_present(output, &mut nodes, "info", reason)?;
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes,
    }))
}

fn build_batch_host_key_output(
    entry: &OperationTree,
    batch: &[HostKeyBatchItem],
) -> Result<Option<OperationTree>, NorthError> {
    let Some(output) = resolve_operation_output(entry) else {
        return Ok(None);
    };
    let Some(list_schema) = output
        .children()
        .into_iter()
        .find(|n| n.name() == "fetch-result" && n.kind() == NodeKind::List)
    else {
        return Ok(None);
    };
    let Some(dev_key) = list_schema
        .children()
        .into_iter()
        .find(|n| n.name() == "device" && n.kind() == NodeKind::Leaf)
    else {
        return Ok(None);
    };
    let mut nodes = Vec::with_capacity(batch.len());
    for item in batch {
        let mut children = Vec::new();
        match &item.outcome {
            Ok(outcome) => {
                push_leaf_if_present(list_schema, &mut children, "result", outcome.yang_label())?;
                match outcome {
                    HostKeyFetchOutcome::Updated {
                        fingerprint,
                        previous,
                        rotated,
                    } => {
                        push_leaf_if_present(
                            list_schema,
                            &mut children,
                            "fingerprint",
                            fingerprint,
                        )?;
                        if let Some(prev) = previous.as_deref() {
                            push_leaf_if_present(
                                list_schema,
                                &mut children,
                                "previous-fingerprint",
                                prev,
                            )?;
                        }
                        push_leaf_if_present(
                            list_schema,
                            &mut children,
                            "info",
                            if *rotated {
                                "host key rotated"
                            } else {
                                "host key recorded (TOFU)"
                            },
                        )?;
                    }
                    HostKeyFetchOutcome::Unchanged { fingerprint } => {
                        push_leaf_if_present(
                            list_schema,
                            &mut children,
                            "fingerprint",
                            fingerprint,
                        )?;
                        push_leaf_if_present(
                            list_schema,
                            &mut children,
                            "info",
                            "host key unchanged",
                        )?;
                    }
                    HostKeyFetchOutcome::ChangedRefused { expected, received } => {
                        push_leaf_if_present(list_schema, &mut children, "fingerprint", received)?;
                        push_leaf_if_present(
                            list_schema,
                            &mut children,
                            "previous-fingerprint",
                            expected,
                        )?;
                        push_leaf_if_present(
                            list_schema,
                            &mut children,
                            "info",
                            "remote host key changed; rerun with replace=true to rotate",
                        )?;
                    }
                }
            }
            Err(reason) => {
                push_leaf_if_present(list_schema, &mut children, "result", "failed")?;
                push_leaf_if_present(list_schema, &mut children, "info", reason)?;
            }
        }
        nodes.push(NodeOperation::List {
            node: list_schema.id(),
            keys: vec![(
                dev_key.id(),
                DataValue::Chain(item.device.as_str().to_owned()),
            )],
            children,
        });
    }
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes,
    }))
}

fn build_authgroup_upsert_output(
    entry: &OperationTree,
    name: &str,
    commit: u64,
    fingerprint: Option<&str>,
) -> Result<Option<OperationTree>, NorthError> {
    let Some(output) = resolve_operation_output(entry) else {
        return Ok(None);
    };
    let mut nodes = Vec::new();
    push_leaf_if_present(output, &mut nodes, "name", name)?;
    push_leaf_if_present(output, &mut nodes, "commit", &commit.to_string())?;
    if let Some(fp) = fingerprint {
        push_leaf_if_present(output, &mut nodes, "ssh-key-fingerprint", fp)?;
    }
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes,
    }))
}

fn build_authgroup_delete_output(
    entry: &OperationTree,
    commit: Option<CommitNumber>,
) -> Result<Option<OperationTree>, NorthError> {
    let Some(output) = resolve_operation_output(entry) else {
        return Ok(None);
    };
    let mut nodes = Vec::new();
    push_leaf_if_present(
        output,
        &mut nodes,
        "deleted",
        if commit.is_some() { "true" } else { "false" },
    )?;
    if let Some(c) = commit {
        push_leaf_if_present(output, &mut nodes, "commit", &c.0.to_string())?;
    }
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes,
    }))
}

fn build_authgroup_list_output(
    entry: &OperationTree,
    summaries: &[AuthgroupSummary],
) -> Result<Option<OperationTree>, NorthError> {
    let Some(output) = resolve_operation_output(entry) else {
        return Ok(None);
    };
    let Some(group_list) = output
        .children()
        .into_iter()
        .find(|n| n.name() == "group" && n.kind() == NodeKind::List)
    else {
        return Ok(None);
    };
    let Some(name_key) = group_list
        .children()
        .into_iter()
        .find(|n| n.name() == "name" && n.kind() == NodeKind::Leaf)
    else {
        return Ok(None);
    };
    let umap_leaf_list = group_list
        .children()
        .into_iter()
        .find(|n| n.name() == "umap-users" && n.kind() == NodeKind::LeavesList);
    let mut nodes = Vec::with_capacity(summaries.len());
    for summary in summaries {
        let mut children = Vec::new();
        if let Some(def) = &summary.default_map {
            push_leaf_if_present(
                group_list,
                &mut children,
                "default-remote-name",
                &def.remote_name,
            )?;
            push_leaf_if_present(
                group_list,
                &mut children,
                "default-has-password",
                if def.has_password { "true" } else { "false" },
            )?;
            push_leaf_if_present(
                group_list,
                &mut children,
                "default-has-ssh-key",
                if def.has_ssh_key { "true" } else { "false" },
            )?;
            if let Some(algo) = def.ssh_key_algorithm.as_deref() {
                push_leaf_if_present(group_list, &mut children, "default-ssh-key-algorithm", algo)?;
            }
            if let Some(fp) = def.ssh_public_key_fingerprint.as_deref() {
                push_leaf_if_present(group_list, &mut children, "default-ssh-key-fingerprint", fp)?;
            }
        }
        if let Some(ll) = umap_leaf_list {
            for u in summary.umap.keys() {
                children.push(NodeOperation::ListLeaf {
                    node: ll.id(),
                    value: DataValue::Chain(u.clone()),
                });
            }
        }
        nodes.push(NodeOperation::List {
            node: group_list.id(),
            keys: vec![(
                name_key.id(),
                DataValue::Chain(summary.name.as_str().to_owned()),
            )],
            children,
        });
    }
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes,
    }))
}

fn build_device_set_authgroup_output(
    entry: &OperationTree,
    commit: Option<CommitNumber>,
) -> Result<Option<OperationTree>, NorthError> {
    let Some(output) = resolve_operation_output(entry) else {
        return Ok(None);
    };
    let mut nodes = Vec::new();
    if let Some(c) = commit {
        push_leaf_if_present(output, &mut nodes, "commit", &c.0.to_string())?;
    }
    Ok(Some(OperationTree {
        schema: Arc::clone(&entry.schema),
        operation: entry.operation.clone(),
        direction: OperationDirection::Output,
        nodes,
    }))
}

/// Builds a protocol [`NorthError`] when an onboarding RESTCONF/NETCONF request violates constraints.
pub(super) fn onboarding_protocol_error(
    label: ErrorLabel,
    message: impl Into<String>,
) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label,
        path: None,
        message: message.into(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn map_host_key_outcome(
    outcome: HostKeyFetchOutcome,
) -> nos_north::commands::OnboardingHostKeyOutcome {
    match outcome {
        HostKeyFetchOutcome::Updated {
            fingerprint,
            previous,
            rotated,
        } => nos_north::commands::OnboardingHostKeyOutcome::Updated {
            fingerprint,
            previous,
            rotated,
        },
        HostKeyFetchOutcome::Unchanged { fingerprint } => {
            nos_north::commands::OnboardingHostKeyOutcome::Unchanged { fingerprint }
        }
        HostKeyFetchOutcome::ChangedRefused { expected, received } => {
            nos_north::commands::OnboardingHostKeyOutcome::ChangedRefused { expected, received }
        }
    }
}

impl nos_north::commands::OnboardingEngine for Server {
    async fn list_authgroups(&self) -> Result<Vec<AuthgroupSummary>, NorthError> {
        Server::list_authgroups(self)
    }

    async fn get_authgroup(&self, name: &str) -> Result<Option<AuthgroupSummary>, NorthError> {
        Server::get_authgroup(self, name)
    }

    async fn upsert_authgroup_entry(
        &self,
        name: &str,
        umap_user: Option<&str>,
        entry: AuthgroupEntryInput,
        author: &str,
    ) -> Result<(CommitNumber, AuthgroupSummary), NorthError> {
        Server::upsert_authgroup_entry(self, name, umap_user, entry, author)
    }

    async fn delete_authgroup(
        &self,
        name: &str,
        force: bool,
        author: &str,
    ) -> Result<Option<CommitNumber>, NorthError> {
        Server::delete_authgroup(self, name, force, author)
    }

    async fn set_device_authgroup(
        &self,
        id: &DeviceId,
        authgroup: &str,
        author: &str,
    ) -> Result<Option<CommitNumber>, NorthError> {
        Server::set_device_authgroup(self, id, authgroup, author)
    }

    async fn probe_device_host_key(
        &self,
        host: &str,
        port: u16,
        profile: &str,
    ) -> Result<String, NorthError> {
        let timeouts = match self
            .profiles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .obtain(profile)
        {
            Some(prof) => {
                if adapter_settings(prof).is_some() {
                    return Err(device_cli_error(format!(
                        "profile '{profile}': a device managed through an adapter has no SSH host key"
                    )));
                }
                prof.timeouts
            }
            None => TransportTimeouts::default(),
        };
        probe_host_key(host, port, timeouts)
            .await
            .map_err(|e| NorthError::Usage {
                message: format!(
                    "SSH host-key probe of {host}:{port} failed: {}",
                    describe_failure(&e)
                ),
            })
    }

    async fn fetch_device_host_key(
        &self,
        id: &DeviceId,
        replace: bool,
        author: &str,
    ) -> Result<nos_north::commands::OnboardingHostKeyOutcome, NorthError> {
        let policy = if replace {
            HostKeyFetchPolicy::AllowRotation
        } else {
            HostKeyFetchPolicy::TofuStrict
        };
        Server::fetch_device_host_key(self, id, policy, author)
            .await
            .map(map_host_key_outcome)
    }

    async fn fetch_devices_host_keys(
        &self,
        devices: &[DeviceId],
        replace: bool,
        max_parallel: usize,
        author: &str,
    ) -> Result<Vec<nos_north::commands::OnboardingBatchHostKeyItem>, NorthError> {
        let policy = if replace {
            HostKeyFetchPolicy::AllowRotation
        } else {
            HostKeyFetchPolicy::TofuStrict
        };
        let items =
            Server::fetch_host_keys_batch(self, devices, policy, max_parallel, author).await?;
        Ok(items
            .into_iter()
            .map(|item| nos_north::commands::OnboardingBatchHostKeyItem {
                device: item.device,
                outcome: item.outcome.map(map_host_key_outcome),
            })
            .collect())
    }
}
