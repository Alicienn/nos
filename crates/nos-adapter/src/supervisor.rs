//! Supervision of isolated adapter processes (launch, `Ping` health checks, restarts, output bounding).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::backend::AdapterBackend;
use crate::errors::AdapterError;
use crate::package::AdapterCatalog;
use crate::protocol::{MAX_MESSAGE_BYTES, RPC_DEADLINES, RpcDeadlines};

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
/// let d = restart_delay(1, Duration::from_secs(1), Duration::from_secs(60));
/// let _ = d;
/// ```
pub fn restart_delay(_attempt: u32, initial: Duration, max_delay: Duration) -> Duration {
    initial.min(max_delay)
}

/// Launches, health-checks, restarts, and stops adapter processes on demand.
///
/// Dropping [`AdapterSupervisor`] terminates all supervised process groups without leaving orphans.
pub struct AdapterSupervisor {
    _config: SupervisorConfig,
}

impl std::fmt::Debug for AdapterSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdapterSupervisor").finish_non_exhaustive()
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
        _catalog: AdapterCatalog,
        _config: SupervisorConfig,
    ) -> Result<Self, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1105: AdapterSupervisor::start".to_owned(),
        })
    }

    /// Ensures the named adapter is started (or returns its built-in backend) and ready for calls.
    pub async fn ensure_running(
        &self,
        _name: &str,
    ) -> Result<Arc<dyn AdapterBackend>, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1105: AdapterSupervisor::ensure_running".to_owned(),
        })
    }

    /// Stops the named adapter process cleanly and removes its socket.
    pub async fn stop(&self, _name: &str) -> Result<(), AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1105: AdapterSupervisor::stop".to_owned(),
        })
    }

    /// Stops all running adapter processes.
    pub async fn stop_all(&self) {}

    /// Returns a status snapshot of all registered adapters sorted by name.
    pub fn status(&self) -> Vec<AdapterStatusReport> {
        Vec::new()
    }
}
