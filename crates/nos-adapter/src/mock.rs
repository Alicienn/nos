//! Scripted mock `nos.adapter.v1` gRPC server for unit and integration testing.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::errors::AdapterError;

/// Scripted fail-point configuration for [`MockAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockFailPoint {
    /// RPC name (`Describe`, `Connect`, `GetConfig`, `Prepare`, `Commit`, etc.).
    pub rpc: String,
    /// Optional device filter (`None` matches any device).
    #[serde(default)]
    pub device: Option<String>,
    /// 1-based invocation count on which the fault fires.
    pub nth: u32,
    /// Fault payload returned on the matching call.
    pub fault: MockFaultSpec,
}

/// Scripted fault specification inside [`MockFailPoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockFaultSpec {
    /// Fault code name (`UNREACHABLE`, `REJECTED_BY_DEVICE`, `VALIDATION`, `NOT_CONNECTED`, etc.).
    pub code: String,
    /// Fault message.
    pub message: String,
    /// Effect name (`UNCHANGED`, `MODIFIED`, `UNCERTAIN`).
    pub effect: String,
    /// Whether the fault is retryable.
    #[serde(default)]
    pub retryable: bool,
}

/// Scripted notification emitted by [`MockAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockNotificationSpec {
    /// Delay in milliseconds before emitting this notification.
    pub after_ms: u64,
    /// Device inventory name.
    pub device: String,
    /// Kind (`EVENT`, `ALARM`, `CONFIG_CHANGE`, `STATE`).
    pub kind: String,
    /// Severity (`indeterminate`, `warning`, `minor`, `major`, `critical`, `cleared`).
    #[serde(default = "default_severity")]
    pub severity: String,
    /// JSON payload.
    #[serde(default)]
    pub payload: Value,
    /// Optional native text.
    #[serde(default)]
    pub native_text: String,
}

fn default_severity() -> String {
    "warning".to_owned()
}

/// Scripted capabilities block for [`MockScript`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockCapabilitiesSpec {
    /// Whether `atomic_commit` is declared.
    #[serde(default = "default_true")]
    pub atomic_commit: bool,
    /// Rollback strategy (`none`, `native`, `inverse_commands`, `snapshot_restore`).
    #[serde(default = "default_rollback")]
    pub rollback: String,
    /// Fingerprint kind (`none`, `hash_of_config`, `device_signature`).
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    /// Whether fingerprint is cheap.
    #[serde(default = "default_true")]
    pub fingerprint_cheap: bool,
    /// Notifications supported.
    #[serde(default)]
    pub notifications: bool,
    /// State data supported.
    #[serde(default)]
    pub state_data: bool,
    /// Actions supported.
    #[serde(default)]
    pub actions: bool,
    /// Whether `Prepare` requires `desired_config_json`.
    #[serde(default)]
    pub needs_full_config: bool,
    /// Maximum changes per `Prepare`.
    #[serde(default = "default_max_changes")]
    pub max_changes_per_prepare: u32,
    /// Optional native plan language.
    #[serde(default = "default_plan_lang")]
    pub native_plan_language: String,
}

fn default_true() -> bool {
    true
}
fn default_rollback() -> String {
    "native".to_owned()
}
fn default_fingerprint() -> String {
    "hash_of_config".to_owned()
}
fn default_max_changes() -> u32 {
    10_000
}
fn default_plan_lang() -> String {
    "mock".to_owned()
}

impl Default for MockCapabilitiesSpec {
    fn default() -> Self {
        Self {
            atomic_commit: true,
            rollback: default_rollback(),
            fingerprint: default_fingerprint(),
            fingerprint_cheap: true,
            notifications: false,
            state_data: false,
            actions: false,
            needs_full_config: false,
            max_changes_per_prepare: default_max_changes(),
            native_plan_language: default_plan_lang(),
        }
    }
}

/// Initial per-device state in [`MockScript`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockDeviceSpec {
    /// Initial configuration JSON object.
    #[serde(default)]
    pub config: Value,
    /// Initial operational state JSON object.
    #[serde(default)]
    pub state: Value,
}

/// Chaos injection options for testing supervision and failure handling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockChaosSpec {
    /// Never bind the Unix socket (simulates startup hang).
    #[serde(default)]
    pub never_listen: bool,
    /// Exit immediately when the named RPC is called.
    #[serde(default)]
    pub crash_on_call: Option<String>,
    /// Exit code used on `crash_on_call`.
    #[serde(default = "default_crash_code")]
    pub crash_exit_code: i32,
    /// Hang on `Ping` requests without replying.
    #[serde(default)]
    pub ignore_ping: bool,
    /// Print token and environment variable names to stdout for leak/redaction tests.
    #[serde(default)]
    pub print_secrets_to_stdout: bool,
    /// Number of stdout lines to emit rapidly for flood-protection tests.
    #[serde(default)]
    pub flood_stdout_lines: u32,
    /// Override `protocol_version` returned in `Describe`.
    #[serde(default = "default_proto_version")]
    pub protocol_version: u32,
}

fn default_crash_code() -> i32 {
    3
}
fn default_proto_version() -> u32 {
    1
}

impl Default for MockChaosSpec {
    fn default() -> Self {
        Self {
            never_listen: false,
            crash_on_call: None,
            crash_exit_code: default_crash_code(),
            ignore_ping: false,
            print_secrets_to_stdout: false,
            flood_stdout_lines: 0,
            protocol_version: default_proto_version(),
        }
    }
}

/// Full YAML/in-memory script driving a [`MockAdapter`].
///
/// ```
/// use nos_adapter::mock::MockScript;
///
/// let s = MockScript::default();
/// assert_eq!(s.chaos.protocol_version, 1);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockScript {
    /// Advertised adapter capabilities.
    #[serde(default)]
    pub capabilities: MockCapabilitiesSpec,
    /// Seeded devices by inventory name.
    #[serde(default)]
    pub devices: BTreeMap<String, MockDeviceSpec>,
    /// Scripted RPC fail points.
    #[serde(default)]
    pub fail_points: Vec<MockFailPoint>,
    /// Scripted notifications.
    #[serde(default)]
    pub notifications: Vec<MockNotificationSpec>,
    /// Chaos behavior flags.
    #[serde(default)]
    pub chaos: MockChaosSpec,
}

/// Redacted journal entry recorded by [`MockAdapter`] (never contains secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockJournalEntry {
    /// RPC name.
    pub rpc: String,
    /// Target device name if applicable.
    pub device: Option<String>,
    /// Sanitized arguments summary without secret values.
    pub args: Value,
    /// Timestamp in Unix milliseconds.
    pub ts_ms: u64,
}

/// Handle to a running in-process [`MockAdapter`] instance.
#[derive(Debug)]
pub struct MockHandle {
    socket_path: std::path::PathBuf,
}

impl MockHandle {
    /// Unix socket path where the mock gRPC server is listening.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Simulates an out-of-band configuration change on `device` inside the mock.
    pub fn change_out_of_band(&self, _device: &str, _config: Value) -> Result<(), AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1103: MockHandle::change_out_of_band".to_owned(),
        })
    }

    /// Returns all recorded RPC journal entries (secrets redacted).
    pub fn journal(&self) -> Vec<MockJournalEntry> {
        Vec::new()
    }

    /// Counts recorded calls matching `rpc`.
    pub fn calls(&self, _rpc: &str) -> usize {
        0
    }

    /// Stops the in-process mock server cleanly.
    pub async fn stop(self) {}
}

/// In-process scripted mock adapter server.
pub struct MockAdapter;

impl MockAdapter {
    /// Spawns an in-process `nos.adapter.v1` mock server on a Unix socket in `socket_dir`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_adapter::mock::{MockAdapter, MockScript};
    ///
    /// # async fn example() -> Result<(), nos_adapter::errors::AdapterError> {
    /// let _h = MockAdapter::spawn_in_process(
    ///     Path::new("/tmp"),
    ///     "00".repeat(32).as_str(),
    ///     MockScript::default(),
    /// ).await?;
    /// # Ok(()) }
    /// ```
    pub async fn spawn_in_process(
        _socket_dir: &Path,
        _token: &str,
        _script: MockScript,
    ) -> Result<MockHandle, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1103: MockAdapter::spawn_in_process".to_owned(),
        })
    }
}
