//! Supervision of isolated adapter processes (launch, `Ping` health checks, restarts, output bounding).

use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::backend::{
    AdapterBackend, BackendFuture, Capabilities, Change, CommitOutcome, ConnectionTarget,
    FingerprintKind, FingerprintValue, NotificationStream, PingOutcome, PreparedPlan,
    RollbackStrategy,
};
use crate::client::{GrpcBackend, GrpcClientConfig};
use crate::credentials::Credentials;
use crate::errors::{AdapterEffect, AdapterError};
use crate::package::{AdapterCatalog, AdapterPackage, BuiltinKind, RuntimeSpec};
use crate::protocol::{
    MAX_ERROR_MESSAGE_BYTES, MAX_MESSAGE_BYTES, MAX_SOCKET_PATH_BYTES, PROTOCOL_NAME,
    PROTOCOL_VERSION, RPC_DEADLINES, RpcDeadlines, sanitize_text,
};

/// Minimum allowed process memory limit in MiB when `memory_limit_mib` is configured.
pub const MIN_MEMORY_MIB: u64 = 512;

/// Default maximum stdout/stderr line length in bytes (8 KiB).
pub const MAX_LOG_LINE_BYTES: usize = 8 * 1024;

/// Default maximum stdout/stderr log rate per adapter stream in lines per second.
pub const MAX_LOG_LINES_PER_SEC: u32 = 1000;

/// Lifecycle status of a supervised adapter instance.
///
/// ```
/// use nos_adapter::supervisor::AdapterStatus;
///
/// assert_eq!(AdapterStatus::Running.as_str(), "running");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdapterStatus {
    /// Process started, waiting for socket and `Describe` validation.
    Starting,
    /// Socket active, `Describe` succeeded, ready for calls.
    Running,
    /// Process stopped cleanly on request.
    Stopped,
    /// Exceeded maximum consecutive start failures (`5` by default).
    Failed,
}

impl AdapterStatus {
    /// Stable lowercase text representation (`starting`, `running`, `stopped`, `failed`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

/// Configuration for [`AdapterSupervisor`].
///
/// ```
/// use nos_adapter::supervisor::SupervisorConfig;
///
/// let cfg = SupervisorConfig::default();
/// assert_eq!(cfg.max_start_failures, 5);
/// assert_eq!(cfg.health_failures_threshold, 3);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorConfig {
    /// State directory where the `0700` `adapters/` socket directory is created.
    pub state_directory: PathBuf,
    /// Maximum wait for socket creation and initial `Describe` (default 30 s).
    pub startup_timeout: Duration,
    /// Interval between periodic `Ping` health checks (default 10 s).
    pub health_interval: Duration,
    /// Consecutive missed `Ping`s before killing and restarting (default 3).
    pub health_failures_threshold: u32,
    /// Initial restart backoff delay (default 1 s).
    pub restart_initial: Duration,
    /// Maximum restart backoff delay (default 60 s).
    pub restart_max: Duration,
    /// Consecutive start failures before entering `Failed` (default 5).
    pub max_start_failures: u32,
    /// Graceful stop wait before killing the process group (default 1 s).
    pub stop_timeout: Duration,
    /// Optional per-process `RLIMIT_DATA` cap in MiB (`>= 512`).
    pub memory_limit_mib: Option<u64>,
    /// Maximum gRPC message size in bytes.
    pub max_message_bytes: usize,
    /// Per-RPC deadlines.
    pub rpc_deadlines: RpcDeadlines,
    /// Maximum stdout/stderr line length in bytes.
    pub max_log_line_bytes: usize,
    /// Maximum stdout/stderr lines logged per second before rate-limiting.
    pub max_log_lines_per_sec: u32,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            state_directory: PathBuf::from("nos-state"),
            startup_timeout: Duration::from_secs(30),
            health_interval: Duration::from_secs(10),
            health_failures_threshold: 3,
            restart_initial: Duration::from_secs(1),
            restart_max: Duration::from_secs(60),
            max_start_failures: 5,
            stop_timeout: Duration::from_secs(1),
            memory_limit_mib: None,
            max_message_bytes: MAX_MESSAGE_BYTES,
            rpc_deadlines: RPC_DEADLINES,
            max_log_line_bytes: MAX_LOG_LINE_BYTES,
            max_log_lines_per_sec: MAX_LOG_LINES_PER_SEC,
        }
    }
}

/// Snapshot of a supervised adapter's runtime status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterStatusReport {
    /// Adapter package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Current lifecycle status.
    pub status: AdapterStatus,
    /// OS process ID if currently running (`None` for built-in or stopped).
    pub pid: Option<u32>,
    /// Number of restarts since initial start.
    pub restarts: u32,
    /// Last reported `devices_connected` from `Ping`.
    pub devices_connected: u32,
    /// Sanitized reason of the last failure, if any.
    pub last_error: Option<String>,
    /// Count of stdout/stderr lines dropped due to rate limiting.
    pub dropped_log_lines: u64,
}

/// Computes exponential restart backoff (`initial * 2^(attempt - 1)`), capped at `max_delay` without overflow.
///
/// ```
/// use std::time::Duration;
/// use nos_adapter::supervisor::restart_delay;
///
/// let d = restart_delay(3, Duration::from_secs(1), Duration::from_secs(60));
/// assert_eq!(d, Duration::from_secs(4));
/// ```
pub fn restart_delay(attempt: u32, initial: Duration, max_delay: Duration) -> Duration {
    let shift = attempt.saturating_sub(1);
    if shift >= 31 {
        return if initial.is_zero() {
            Duration::ZERO
        } else {
            max_delay
        };
    }
    initial
        .checked_mul(1_u32 << shift)
        .map_or(max_delay, |delay| delay.min(max_delay))
}

/// A run shorter than this that ends by itself counts as a failure towards the abandon limit.
const STABLE_RUN: Duration = Duration::from_secs(60);
/// Pause between two attempts to reach the socket of a starting adapter.
const CONNECT_RETRY: Duration = Duration::from_millis(20);
/// Maximum wait for a killed process to be reaped.
const REAP_WAIT: Duration = Duration::from_secs(5);
/// Wait for the output readers to drain after the process is gone.
const READER_GRACE: Duration = Duration::from_millis(300);
/// `PATH` of the adapter processes: absolute system directories only.
const CHILD_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// Capacity of the notification buffer of each adapter connection.
const NOTIFICATION_BUFFER: usize = 256;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ------------------------------------------------------------------ shared state

struct EntryState {
    status: AdapterStatus,
    pid: Option<u32>,
    restarts: u32,
    devices_connected: u32,
    last_error: Option<String>,
    backend: Option<Arc<dyn AdapterBackend>>,
    /// Number of failed start attempts (lets `ensure_running` notice a failure of its attempt).
    fail_seq: u64,
    runner_active: bool,
    runner: Option<JoinHandle<()>>,
}

struct Entry {
    package: AdapterPackage,
    state: Mutex<EntryState>,
    /// Bumped at every state change.
    changed: watch::Sender<u64>,
    /// `true` once a stop is requested (level-triggered).
    stop: watch::Sender<bool>,
    dropped_lines: Arc<AtomicU64>,
}

impl Entry {
    fn new(package: AdapterPackage) -> Self {
        Self {
            package,
            state: Mutex::new(EntryState {
                status: AdapterStatus::Stopped,
                pid: None,
                restarts: 0,
                devices_connected: 0,
                last_error: None,
                backend: None,
                fail_seq: 0,
                runner_active: false,
                runner: None,
            }),
            changed: watch::channel(0).0,
            stop: watch::channel(false).0,
            dropped_lines: Arc::new(AtomicU64::new(0)),
        }
    }

    fn name(&self) -> &str {
        &self.package.manifest.name
    }

    fn touch(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn update<R>(&self, f: impl FnOnce(&mut EntryState) -> R) -> R {
        let out = f(&mut lock(&self.state));
        self.touch();
        out
    }
}

struct Shared {
    config: SupervisorConfig,
    socket_dir: PathBuf,
    entries: BTreeMap<String, Arc<Entry>>,
    shutdown: AtomicBool,
}

/// Launches, health-checks, restarts, and stops adapter processes on demand.
///
/// Dropping [`AdapterSupervisor`] terminates all supervised process groups without leaving orphans.
pub struct AdapterSupervisor {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for AdapterSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdapterSupervisor").finish_non_exhaustive()
    }
}

impl Drop for AdapterSupervisor {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        for entry in self.shared.entries.values() {
            let (pid, runner) = {
                let mut state = lock(&entry.state);
                state.runner_active = false;
                state.status = AdapterStatus::Stopped;
                state.backend = None;
                (state.pid.take(), state.runner.take())
            };
            if let Some(runner) = runner {
                runner.abort();
            }
            if let Some(pid) = pid {
                // The process is its own group leader: this reaches its children too.
                let _ = std::process::Command::new(kill_program())
                    .args(["-s", "KILL", "--"])
                    .arg(format!("-{pid}"))
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            remove_socket(
                &self
                    .shared
                    .socket_dir
                    .join(format!("{}.sock", entry.name())),
            );
        }
    }
}

impl AdapterSupervisor {
    /// Initializes the supervisor, validates the `0700` socket directory, and removes stale `*.sock` files.
    ///
    /// Does not start any adapter processes eagerly; processes are started lazily by [`Self::ensure_running`].
    ///
    /// ```no_run
    /// use nos_adapter::package::AdapterCatalog;
    /// use nos_adapter::supervisor::{AdapterSupervisor, SupervisorConfig};
    ///
    /// # async fn example() -> Result<(), nos_adapter::errors::AdapterError> {
    /// let _sup = AdapterSupervisor::start(AdapterCatalog::new(), SupervisorConfig::default()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn start(
        catalog: AdapterCatalog,
        config: SupervisorConfig,
    ) -> Result<Self, AdapterError> {
        if let Some(mib) = config.memory_limit_mib
            && (mib < MIN_MEMORY_MIB || mib.checked_mul(1024 * 1024).is_none())
        {
            return Err(AdapterError::InvalidData {
                reason: format!(
                    "memory limit of {mib} MiB is out of range (minimum {MIN_MEMORY_MIB} MiB)"
                ),
            });
        }
        let state_directory = std::path::absolute(&config.state_directory)
            .map_err(|error| io_error(&config.state_directory, &error))?;
        let socket_dir = prepare_socket_dir(&state_directory)?;
        remove_stale_sockets(&socket_dir);
        let entries = catalog
            .packages()
            .map(|package| {
                (
                    package.manifest.name.clone(),
                    Arc::new(Entry::new(package.clone())),
                )
            })
            .collect();
        let config = SupervisorConfig {
            state_directory,
            ..config
        };
        Ok(Self {
            shared: Arc::new(Shared {
                config,
                socket_dir,
                entries,
                shutdown: AtomicBool::new(false),
            }),
        })
    }

    fn entry(&self, name: &str) -> Result<Arc<Entry>, AdapterError> {
        self.shared
            .entries
            .get(name)
            .cloned()
            .ok_or_else(|| AdapterError::UnknownPackage {
                package: name.to_owned(),
            })
    }

    /// Ensures the named adapter is started (or returns its built-in backend) and ready for calls.
    ///
    /// Returns [`AdapterError::StartFailed`] when the adapter does not reach `Running`; restarts then
    /// continue in the background until the adapter is `Failed`, which is final until [`Self::stop`].
    pub async fn ensure_running(
        &self,
        name: &str,
    ) -> Result<Arc<dyn AdapterBackend>, AdapterError> {
        let entry = self.entry(name)?;
        if let RuntimeSpec::Builtin { kind } = &entry.package.manifest.runtime {
            return builtin_backend(&entry, *kind);
        }
        let mut changes = entry.changed.subscribe();
        let mut failures_seen: Option<u64> = None;
        loop {
            let mut spawned = false;
            let decision = {
                let mut state = lock(&entry.state);
                match (state.status, state.backend.clone()) {
                    (AdapterStatus::Running, Some(backend)) => Some(Ok(backend)),
                    (AdapterStatus::Failed, _) => Some(Err(start_failed(name, &state))),
                    _ => {
                        if !state.runner_active {
                            state.runner_active = true;
                            state.status = AdapterStatus::Starting;
                            state.pid = None;
                            state.backend = None;
                            state.restarts = 0;
                            state.last_error = None;
                            entry.stop.send_replace(false);
                            state.runner = Some(tokio::spawn(run(
                                Arc::clone(&self.shared),
                                Arc::clone(&entry),
                            )));
                            spawned = true;
                        }
                        match failures_seen {
                            None => {
                                failures_seen = Some(state.fail_seq);
                                None
                            }
                            Some(seen) if state.fail_seq > seen => {
                                Some(Err(start_failed(name, &state)))
                            }
                            Some(_) => None,
                        }
                    }
                }
            };
            if spawned {
                entry.touch();
            }
            if let Some(result) = decision {
                return result;
            }
            if changes.changed().await.is_err() {
                return Err(AdapterError::Internal {
                    message: "adapter supervisor state is gone".to_owned(),
                    effect: AdapterEffect::Unchanged,
                });
            }
        }
    }

    /// Stops the named adapter process cleanly and removes its socket.
    pub async fn stop(&self, name: &str) -> Result<(), AdapterError> {
        let entry = self.entry(name)?;
        let changes = entry.changed.subscribe();
        request_stop(&entry);
        wait_stopped(&entry, changes).await;
        Ok(())
    }

    /// Stops all running adapter processes.
    pub async fn stop_all(&self) {
        let entries: Vec<Arc<Entry>> = self.shared.entries.values().cloned().collect();
        let subscriptions: Vec<_> = entries
            .iter()
            .map(|entry| entry.changed.subscribe())
            .collect();
        for entry in &entries {
            request_stop(entry);
        }
        for (entry, changes) in entries.iter().zip(subscriptions) {
            wait_stopped(entry, changes).await;
        }
    }

    /// Returns a status snapshot of all registered adapters sorted by name.
    pub fn status(&self) -> Vec<AdapterStatusReport> {
        self.shared
            .entries
            .values()
            .map(|entry| {
                let state = lock(&entry.state);
                AdapterStatusReport {
                    name: entry.name().to_owned(),
                    version: entry.package.manifest.version.clone(),
                    status: state.status,
                    pid: state.pid,
                    restarts: state.restarts,
                    devices_connected: state.devices_connected,
                    last_error: state.last_error.clone(),
                    dropped_log_lines: entry.dropped_lines.load(Ordering::Relaxed),
                }
            })
            .collect()
    }
}

fn start_failed(name: &str, state: &EntryState) -> AdapterError {
    AdapterError::StartFailed {
        adapter: name.to_owned(),
        reason: state
            .last_error
            .clone()
            .unwrap_or_else(|| "the adapter is not running".to_owned()),
    }
}

/// Asks the runner of `entry` to stop, or marks an idle adapter as stopped.
fn request_stop(entry: &Entry) {
    let idle = {
        let mut state = lock(&entry.state);
        if state.runner_active {
            false
        } else {
            state.status = AdapterStatus::Stopped;
            state.pid = None;
            state.backend = None;
            true
        }
    };
    if idle {
        entry.touch();
    } else {
        entry.stop.send_replace(true);
    }
}

async fn wait_stopped(entry: &Entry, mut changes: watch::Receiver<u64>) {
    loop {
        if !lock(&entry.state).runner_active {
            return;
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

// ------------------------------------------------------------------ built-in adapters

fn builtin_backend(
    entry: &Entry,
    kind: BuiltinKind,
) -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    let name = entry.name().to_owned();
    let result = {
        let mut state = lock(&entry.state);
        if let (AdapterStatus::Running, Some(backend)) = (state.status, &state.backend) {
            return Ok(Arc::clone(backend));
        }
        let created = match crate::builtin::create(kind) {
            Ok(backend) => Ok(backend),
            // The built-in adapters are delivered by other packages: until then the registry
            // answers "unsupported" and the supervisor serves a placeholder that only describes itself.
            Err(AdapterError::NotSupported { .. }) => {
                tracing::warn!(
                    target: "nos_adapter::supervisor",
                    adapter = %name,
                    kind = kind.as_str(),
                    "built-in adapter not available yet, serving a placeholder"
                );
                let placeholder: Arc<dyn AdapterBackend> = Arc::new(PendingBuiltin {
                    name: name.clone(),
                    version: entry.package.manifest.version.clone(),
                    kind,
                });
                Ok(placeholder)
            }
            Err(error) => Err(error),
        };
        match created {
            Ok(backend) => {
                state.status = AdapterStatus::Running;
                state.backend = Some(Arc::clone(&backend));
                state.pid = None;
                Ok(backend)
            }
            Err(error) => {
                let reason = sanitize_text(&error.to_string(), MAX_ERROR_MESSAGE_BYTES, false);
                state.status = AdapterStatus::Failed;
                state.last_error = Some(reason.clone());
                Err(AdapterError::StartFailed {
                    adapter: name,
                    reason,
                })
            }
        }
    };
    entry.touch();
    result
}

/// Stand-in for a built-in adapter whose implementation is not delivered yet.
struct PendingBuiltin {
    name: String,
    version: String,
    kind: BuiltinKind,
}

impl PendingBuiltin {
    fn unsupported<'a, T: Send + 'a>(
        &self,
        operation: &str,
    ) -> BackendFuture<'a, Result<T, AdapterError>> {
        let error = AdapterError::NotSupported {
            operation: format!("{operation} on the built-in {} adapter", self.kind.as_str()),
        };
        Box::pin(async move { Err(error) })
    }
}

impl AdapterBackend for PendingBuiltin {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        let capabilities = Capabilities {
            protocol_version: PROTOCOL_VERSION,
            adapter_name: self.name.clone(),
            adapter_version: self.version.clone(),
            atomic_commit: false,
            rollback: RollbackStrategy::None,
            fingerprint: FingerprintKind::None,
            fingerprint_cheap: false,
            notifications: false,
            state_data: false,
            actions: false,
            needs_full_config: false,
            max_changes_per_prepare: 0,
            native_plan_language: self.kind.as_str().to_owned(),
            settings_schema_json: "{}".to_owned(),
        };
        Box::pin(async move { Ok(capabilities) })
    }

    fn connect<'a>(
        &'a self,
        _target: &'a ConnectionTarget,
        _credentials: &'a Credentials,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        self.unsupported("Connect")
    }

    fn disconnect<'a>(&'a self, _device: &'a str) -> BackendFuture<'a, Result<(), AdapterError>> {
        self.unsupported("Disconnect")
    }

    fn get_config<'a>(
        &'a self,
        _device: &'a str,
        _filter: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        self.unsupported("GetConfig")
    }

    fn get_state<'a>(
        &'a self,
        _device: &'a str,
        _paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        self.unsupported("GetState")
    }

    fn prepare<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _changes: &'a [Change],
        _desired_config_json: Option<&'a str>,
        _dry_run: bool,
    ) -> BackendFuture<'a, Result<PreparedPlan, AdapterError>> {
        self.unsupported("Prepare")
    }

    fn commit<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _token: &'a str,
    ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>> {
        self.unsupported("Commit")
    }

    fn abort<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        self.unsupported("Abort")
    }

    fn revert<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _revert_token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        self.unsupported("Revert")
    }

    fn fingerprint<'a>(
        &'a self,
        _device: &'a str,
    ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>> {
        self.unsupported("Fingerprint")
    }

    fn action<'a>(
        &'a self,
        _device: &'a str,
        _path: &'a str,
        _input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        self.unsupported("Action")
    }

    fn notifications<'a>(
        &'a self,
        _devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        self.unsupported("Notifications")
    }

    fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>> {
        Box::pin(async move {
            Ok(PingOutcome {
                adapter_time_ms: 0,
                devices_connected: 0,
            })
        })
    }
}

// ------------------------------------------------------------------ socket directory

fn io_error(path: &Path, error: &io::Error) -> AdapterError {
    AdapterError::Io {
        path: path.to_path_buf(),
        message: sanitize_text(&error.to_string(), MAX_ERROR_MESSAGE_BYTES, false),
    }
}

fn refuse_dir(path: &Path, why: &str) -> AdapterError {
    AdapterError::Io {
        path: path.to_path_buf(),
        message: format!("the adapter socket directory is refused: {why}"),
    }
}

/// Creates (mode `0700`) or validates `<state>/adapters`: a real directory, mode exactly `0700`,
/// owned by the current user. A symbolic link is refused.
fn prepare_socket_dir(state_directory: &Path) -> Result<PathBuf, AdapterError> {
    let dir = state_directory.join("adapters");
    std::fs::create_dir_all(state_directory).map_err(|error| io_error(state_directory, &error))?;
    match std::fs::symlink_metadata(&dir) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|error| io_error(&dir, &error))?;
            // The umask can only clear bits: make the mode exact.
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|error| io_error(&dir, &error))?;
        }
        Err(error) => return Err(io_error(&dir, &error)),
    }
    let meta = std::fs::symlink_metadata(&dir).map_err(|error| io_error(&dir, &error))?;
    if meta.file_type().is_symlink() {
        return Err(refuse_dir(&dir, "it is a symbolic link"));
    }
    if !meta.is_dir() {
        return Err(refuse_dir(&dir, "it is not a directory"));
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        return Err(refuse_dir(&dir, "its mode is not 0700"));
    }
    let me = std::fs::metadata("/proc/self")
        .map_err(|error| io_error(Path::new("/proc/self"), &error))?;
    if meta.uid() != me.uid() {
        return Err(refuse_dir(&dir, "it belongs to another user"));
    }
    Ok(dir)
}

/// Removes the socket files (`*.sock`) a previous run left behind; other files are kept.
fn remove_stale_sockets(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_socket = entry.file_type().is_ok_and(|kind| kind.is_socket());
        if is_socket && path.extension().is_some_and(|ext| ext == "sock") {
            remove_socket(&path);
        }
    }
}

fn remove_socket(path: &Path) {
    if let Err(error) = std::fs::remove_file(path)
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(target: "nos_adapter::supervisor", "cannot remove a socket file: {}", error.kind());
    }
}

// ------------------------------------------------------------------ process helpers

fn first_existing(candidates: &[&'static str], fallback: &'static str) -> &'static str {
    candidates
        .iter()
        .copied()
        .find(|path| Path::new(path).exists())
        .unwrap_or(fallback)
}

fn kill_program() -> &'static str {
    first_existing(&["/usr/bin/kill", "/bin/kill"], "kill")
}

fn prlimit_program() -> &'static str {
    first_existing(
        &["/usr/bin/prlimit", "/bin/prlimit", "/usr/sbin/prlimit"],
        "prlimit",
    )
}

/// Sends `signal` to the whole process group led by `pgid` (through the system "kill" command).
async fn signal_group(pgid: u32, signal: &str) {
    let _ = Command::new(kill_program())
        .args(["-s", signal, "--"])
        .arg(format!("-{pgid}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

/// Ends the process group: `SIGTERM` then, after `grace`, `SIGKILL`; with `None`, `SIGKILL` at once.
/// The group is killed in all cases so that no child outlives its leader.
async fn teardown(child: &mut Child, pgid: u32, grace: Option<Duration>) {
    if let Some(grace) = grace {
        signal_group(pgid, "TERM").await;
        if tokio::time::timeout(grace, child.wait()).await.is_ok() {
            signal_group(pgid, "KILL").await;
            return;
        }
    }
    signal_group(pgid, "KILL").await;
    let _ = tokio::time::timeout(REAP_WAIT, child.wait()).await;
}

fn exit_text(status: io::Result<ExitStatus>) -> String {
    match status {
        Ok(status) => format!("the process exited ({status})"),
        Err(error) => format!("the process cannot be waited for ({})", error.kind()),
    }
}

/// Masks the token and bounds a failure reason before it is stored or returned.
fn clean_reason(reason: &str, token: &str) -> String {
    let masked = if token.is_empty() {
        reason.to_owned()
    } else {
        reason.replace(token, "***")
    };
    sanitize_text(&masked, MAX_ERROR_MESSAGE_BYTES, false)
}

fn new_token() -> io::Result<String> {
    use std::io::Read;
    let mut bytes = [0_u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Resolves when a stop is requested (level-triggered, cancel-safe).
async fn stopped(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Sleeps `delay`; returns `true` when a stop was requested meanwhile.
async fn sleep_or_stop(delay: Duration, rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        biased;
        () = stopped(rx) => true,
        () = tokio::time::sleep(delay) => false,
    }
}

// ------------------------------------------------------------------ adapter output

struct ReaderContext {
    adapter: String,
    stream: &'static str,
    token: String,
    max_line: usize,
    max_per_sec: u32,
    dropped: Arc<AtomicU64>,
}

struct Limiter {
    window: Instant,
    used: u32,
    max: u32,
}

impl Limiter {
    fn new(max: u32) -> Self {
        Self {
            window: Instant::now(),
            used: 0,
            max,
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.used = 0;
        }
        if self.used < self.max {
            self.used += 1;
            true
        } else {
            false
        }
    }
}

fn spawn_reader(
    reader: impl AsyncRead + Unpin + Send + 'static,
    context: ReaderContext,
) -> JoinHandle<()> {
    tokio::spawn(read_lines(reader, context))
}

/// Reads `reader` to its end line by line; a line is kept only up to a bound, whatever its length.
async fn read_lines(reader: impl AsyncRead + Unpin, context: ReaderContext) {
    let mut reader = BufReader::with_capacity(16 * 1024, reader);
    // Room for a whole token past the bound, so that masking sees every complete token.
    let cap = context
        .max_line
        .saturating_add(context.token.len())
        .saturating_add(1);
    let mut line: Vec<u8> = Vec::new();
    let mut limiter = Limiter::new(context.max_per_sec);
    loop {
        let (used, complete) = match reader.fill_buf().await {
            Ok(buf) if !buf.is_empty() => {
                let newline = buf.iter().position(|byte| *byte == b'\n');
                let end = newline.unwrap_or(buf.len());
                let room = cap.saturating_sub(line.len());
                line.extend_from_slice(&buf[..end.min(room)]);
                (
                    newline.map_or(buf.len(), |index| index + 1),
                    newline.is_some(),
                )
            }
            _ => break,
        };
        reader.consume(used);
        if complete {
            emit_line(&context, &mut limiter, &line);
            line.clear();
        }
    }
    emit_line(&context, &mut limiter, &line);
}

/// Journals one output line: token masked, control characters removed, bounded, rate limited.
fn emit_line(context: &ReaderContext, limiter: &mut Limiter, raw: &[u8]) {
    if raw.is_empty() {
        return;
    }
    if !limiter.allow() {
        context.dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let text = String::from_utf8_lossy(raw);
    let masked = if context.token.is_empty() {
        text.into_owned()
    } else {
        text.replace(&context.token, "***")
    };
    let line = sanitize_text(&masked, context.max_line, false);
    tracing::info!(
        target: "nos_adapter::supervisor",
        adapter = %context.adapter,
        stream = context.stream,
        "{line}"
    );
}

async fn finish_readers(readers: Vec<JoinHandle<()>>) {
    for mut reader in readers {
        if tokio::time::timeout(READER_GRACE, &mut reader)
            .await
            .is_err()
        {
            reader.abort();
        }
    }
}

// ------------------------------------------------------------------ launching

struct Live {
    child: Child,
    pid: u32,
    backend: Arc<GrpcBackend>,
    readers: Vec<JoinHandle<()>>,
    socket: PathBuf,
    token: String,
}

enum Launch {
    Up(Box<Live>),
    Failed(String),
    Stopped,
}

enum Step {
    Stop,
    Exit(String),
    Ready(Arc<GrpcBackend>),
    Error(String),
    Timeout,
}

fn build_command(
    shared: &Shared,
    package: &AdapterPackage,
    socket: &Path,
    token: &str,
) -> Result<Command, String> {
    let RuntimeSpec::Process {
        executable,
        args,
        env,
    } = &package.manifest.runtime
    else {
        return Err("the package does not declare a process runtime".to_owned());
    };
    let program = package.root.join(executable);
    let mut command = match shared.config.memory_limit_mib {
        Some(mib) => {
            let bytes = mib
                .checked_mul(1024 * 1024)
                .ok_or_else(|| "the memory limit is too large".to_owned())?;
            let mut command = Command::new(prlimit_program());
            command
                .arg(format!("--data={bytes}"))
                .arg("--")
                .arg(&program);
            command
        }
        None => Command::new(&program),
    };
    command.args(args);
    command.env_clear();
    for (key, value) in env {
        command.env(key, value);
    }
    command
        .env("PATH", CHILD_PATH)
        .env("LANG", "C.UTF-8")
        .env("NOS_ADAPTER_NAME", &package.manifest.name)
        .env("NOS_ADAPTER_PROTOCOL", PROTOCOL_NAME)
        .env("NOS_ADAPTER_SOCKET", socket)
        .env("NOS_ADAPTER_TOKEN", token)
        .current_dir(&package.root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    Ok(command)
}

/// Starts the process and waits until `Describe` succeeds (or the attempt fails).
async fn launch(shared: &Shared, entry: &Entry, stop_rx: &mut watch::Receiver<bool>) -> Launch {
    let config = &shared.config;
    let socket = shared.socket_dir.join(format!("{}.sock", entry.name()));
    if socket.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        return Launch::Failed(format!(
            "the socket path exceeds {MAX_SOCKET_PATH_BYTES} bytes"
        ));
    }
    remove_socket(&socket);
    let token = match new_token() {
        Ok(token) => token,
        Err(error) => {
            return Launch::Failed(format!("no random token ({})", error.kind()));
        }
    };
    let mut command = match build_command(shared, &entry.package, &socket, &token) {
        Ok(command) => command,
        Err(reason) => return Launch::Failed(reason),
    };
    let (mut child, pid) = {
        // The process is recorded in the same step as its creation, so a dropped supervisor
        // always knows it.
        let mut state = lock(&entry.state);
        if shared.shutdown.load(Ordering::SeqCst) || *stop_rx.borrow() {
            return Launch::Stopped;
        }
        let child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                return Launch::Failed(format!("cannot start the process ({})", error.kind()));
            }
        };
        let Some(pid) = child.id() else {
            return Launch::Failed("the process ended at once".to_owned());
        };
        state.pid = Some(pid);
        (child, pid)
    };
    entry.touch();

    let mut readers = Vec::new();
    if let Some(out) = child.stdout.take() {
        readers.push(spawn_reader(
            out,
            reader_context(shared, entry, "stdout", &token),
        ));
    }
    if let Some(err) = child.stderr.take() {
        readers.push(spawn_reader(
            err,
            reader_context(shared, entry, "stderr", &token),
        ));
    }

    let client = GrpcClientConfig {
        socket_path: socket.clone(),
        token: token.clone(),
        max_message_bytes: config.max_message_bytes,
        deadlines: config.rpc_deadlines,
        notification_buffer: NOTIFICATION_BUFFER,
    };
    let ready = async {
        let backend = loop {
            match GrpcBackend::connect(client.clone()).await {
                Ok(backend) => break backend,
                Err(AdapterError::Unavailable { .. } | AdapterError::Timeout { .. }) => {
                    tokio::time::sleep(CONNECT_RETRY).await;
                }
                Err(error) => return Err(error),
            }
        };
        let capabilities = backend.describe().await?;
        if capabilities.protocol_version != PROTOCOL_VERSION {
            return Err(AdapterError::ProtocolVersion {
                expected: PROTOCOL_VERSION,
                received: capabilities.protocol_version,
            });
        }
        Ok(Arc::new(backend))
    };
    let step = tokio::select! {
        biased;
        () = stopped(stop_rx) => Step::Stop,
        status = child.wait() => Step::Exit(exit_text(status)),
        outcome = tokio::time::timeout(config.startup_timeout, ready) => match outcome {
            Ok(Ok(backend)) => Step::Ready(backend),
            Ok(Err(error)) => Step::Error(clean_reason(&error.to_string(), &token)),
            Err(_) => Step::Timeout,
        },
    };

    let (reason, grace) = match step {
        Step::Ready(backend) => {
            return Launch::Up(Box::new(Live {
                child,
                pid,
                backend,
                readers,
                socket,
                token,
            }));
        }
        Step::Stop => (None, Some(config.stop_timeout)),
        Step::Exit(text) => (Some(format!("{text} before it was ready")), None),
        Step::Error(text) => (Some(text), None),
        Step::Timeout => (
            Some(format!(
                "the adapter was not ready after {:?}",
                config.startup_timeout
            )),
            None,
        ),
    };
    teardown(&mut child, pid, grace).await;
    finish_readers(readers).await;
    remove_socket(&socket);
    entry.update(|state| state.pid = None);
    match reason {
        Some(reason) => Launch::Failed(reason),
        None => Launch::Stopped,
    }
}

fn reader_context(
    shared: &Shared,
    entry: &Entry,
    stream: &'static str,
    token: &str,
) -> ReaderContext {
    ReaderContext {
        adapter: entry.name().to_owned(),
        stream,
        token: token.to_owned(),
        max_line: shared.config.max_log_line_bytes,
        max_per_sec: shared.config.max_log_lines_per_sec,
        dropped: Arc::clone(&entry.dropped_lines),
    }
}

// ------------------------------------------------------------------ monitoring and restarts

enum End {
    Stop,
    Exited(String),
    Unhealthy(String),
}

/// Watches a running adapter: process exit, stop request, periodic `Ping`.
async fn monitor(
    config: &SupervisorConfig,
    entry: &Entry,
    live: &mut Live,
    stop_rx: &mut watch::Receiver<bool>,
) -> End {
    let threshold = config.health_failures_threshold.max(1);
    let mut misses = 0_u32;
    loop {
        tokio::select! {
            biased;
            () = stopped(stop_rx) => return End::Stop,
            status = live.child.wait() => return End::Exited(exit_text(status)),
            () = tokio::time::sleep(config.health_interval) => {}
        }
        let ping = tokio::select! {
            biased;
            () = stopped(stop_rx) => return End::Stop,
            status = live.child.wait() => return End::Exited(exit_text(status)),
            ping = live.backend.ping() => ping,
        };
        match ping {
            Ok(outcome) => {
                misses = 0;
                entry.update(|state| state.devices_connected = outcome.devices_connected);
            }
            Err(_) => {
                misses += 1;
                if misses >= threshold {
                    return End::Unhealthy(format!("{misses} consecutive health checks failed"));
                }
            }
        }
    }
}

/// Records a failure; `exhausted` makes it final (`Failed`) and ends the runner.
fn record_failure(entry: &Entry, reason: String, exhausted: bool) {
    entry.update(|state| {
        state.last_error = Some(reason);
        state.fail_seq = state.fail_seq.saturating_add(1);
        state.pid = None;
        state.backend = None;
        state.devices_connected = 0;
        if exhausted {
            state.status = AdapterStatus::Failed;
            state.runner_active = false;
            state.runner = None;
        } else {
            state.status = AdapterStatus::Starting;
        }
    });
}

/// The supervision task of one adapter: launch, watch, restart with backoff, give up when exhausted.
async fn run(shared: Arc<Shared>, entry: Arc<Entry>) {
    let config = &shared.config;
    let mut stop_rx = entry.stop.subscribe();
    let max_failures = config.max_start_failures.max(1);
    let mut consecutive = 0_u32;
    let mut launches = 0_u32;
    loop {
        if *stop_rx.borrow() {
            break;
        }
        if launches > 0 {
            entry.update(|state| state.restarts = state.restarts.saturating_add(1));
        }
        launches += 1;
        entry.update(|state| {
            state.status = AdapterStatus::Starting;
            state.pid = None;
            state.backend = None;
        });
        let reason = match launch(&shared, &entry, &mut stop_rx).await {
            Launch::Stopped => break,
            Launch::Failed(reason) => reason,
            Launch::Up(mut live) => {
                let began = Instant::now();
                entry.update(|state| {
                    state.status = AdapterStatus::Running;
                    state.pid = Some(live.pid);
                    state.backend = Some(live.backend.clone());
                    state.devices_connected = 0;
                });
                tracing::info!(
                    target: "nos_adapter::supervisor",
                    adapter = entry.name(),
                    pid = live.pid,
                    "adapter running"
                );
                let end = monitor(config, &entry, &mut live, &mut stop_rx).await;
                let (reason, grace) = match end {
                    End::Stop => (None, Some(config.stop_timeout)),
                    End::Exited(text) => (Some(text), None),
                    End::Unhealthy(text) => (Some(text), None),
                };
                teardown(&mut live.child, live.pid, grace).await;
                finish_readers(live.readers).await;
                remove_socket(&live.socket);
                let Some(reason) = reason else {
                    break;
                };
                if began.elapsed() >= STABLE_RUN {
                    consecutive = 0;
                }
                clean_reason(&reason, &live.token)
            }
        };
        consecutive = consecutive.saturating_add(1);
        let exhausted = consecutive >= max_failures;
        tracing::warn!(
            target: "nos_adapter::supervisor",
            adapter = entry.name(),
            failures = consecutive,
            exhausted,
            "adapter failed"
        );
        record_failure(&entry, reason, exhausted);
        if exhausted {
            return;
        }
        let delay = restart_delay(consecutive, config.restart_initial, config.restart_max);
        if sleep_or_stop(delay, &mut stop_rx).await {
            break;
        }
    }
    entry.update(|state| {
        state.status = AdapterStatus::Stopped;
        state.pid = None;
        state.backend = None;
        state.devices_connected = 0;
        state.runner_active = false;
        state.runner = None;
    });
}
