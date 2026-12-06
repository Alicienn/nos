//! Core `AdapterBackend` trait and domain types shared by the gRPC client and built-in adapters.

use std::future::Future;
use std::pin::Pin;
use tokio_stream::Stream;

use crate::credentials::Credentials;
use crate::errors::AdapterError;

pub use nos_txn::participant::{Guarantee, NativeStep, RollbackStrategy};

/// Boxed `Send` future returned by `AdapterBackend` methods for object safety (`Arc<dyn AdapterBackend>`).
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Shared environment variable lookup closure used to resolve [`CredentialRefs`](crate::credentials::CredentialRefs).
pub type EnvLookupFn = std::sync::Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Boxed stream of notifications returned by [`AdapterBackend::notifications`].
pub type NotificationStream =
    Pin<Box<dyn Stream<Item = Result<AdapterNotification, AdapterError>> + Send>>;

/// Fingerprint mechanism declared by an adapter in `Describe`.
///
/// ```
/// use nos_adapter::backend::FingerprintKind;
///
/// assert_ne!(FingerprintKind::HashOfConfig, FingerprintKind::None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FingerprintKind {
    /// No fingerprint support.
    None,
    /// Canonical hash of configuration retrieved from the device.
    HashOfConfig,
    /// Native device signature or revision identifier.
    DeviceSignature,
}

/// Capabilities returned by `AdapterBackend::describe`.
///
/// ```
/// use nos_adapter::backend::{Capabilities, FingerprintKind, RollbackStrategy};
///
/// let caps = Capabilities {
///     protocol_version: 1,
///     adapter_name: "example".to_owned(),
///     adapter_version: "0.1.0".to_owned(),
///     atomic_commit: true,
///     rollback: RollbackStrategy::Native,
///     fingerprint: FingerprintKind::HashOfConfig,
///     fingerprint_cheap: true,
///     notifications: false,
///     state_data: true,
///     actions: false,
///     needs_full_config: false,
///     max_changes_per_prepare: 10_000,
///     native_plan_language: "cli".to_owned(),
///     settings_schema_json: "{}".to_owned(),
/// };
/// assert!(caps.atomic_commit);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// Protocol version (`1` for `nos.adapter.v1`).
    pub protocol_version: u32,
    /// Adapter name.
    pub adapter_name: String,
    /// Adapter semantic version.
    pub adapter_version: String,
    /// Whether `Prepare` + `Commit` + `Abort` is atomic on the device.
    pub atomic_commit: bool,
    /// Rollback strategy supported after commit.
    pub rollback: RollbackStrategy,
    /// Fingerprint method supported by the adapter.
    pub fingerprint: FingerprintKind,
    /// Whether `Fingerprint` is cheap enough for `check-sync` without `full`.
    pub fingerprint_cheap: bool,
    /// Whether the adapter supports the `Notifications` stream.
    pub notifications: bool,
    /// Whether the adapter supports `GetState`.
    pub state_data: bool,
    /// Whether the adapter supports `Action`.
    pub actions: bool,
    /// Whether `Prepare` requires `desired_config_json` in addition to `changes`.
    pub needs_full_config: bool,
    /// Maximum number of changes accepted in a single `Prepare` call.
    pub max_changes_per_prepare: u32,
    /// Language label for `NativeStep` output (e.g., `"cli"`, `"tl1"`, `"http"`, `"snmp"`).
    pub native_plan_language: String,
    /// JSON schema describing allowed `settings` keys.
    pub settings_schema_json: String,
}

/// Target device connection parameters passed to `AdapterBackend::connect`.
///
/// Contains no secret values (`Credentials` are passed separately).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionTarget {
    /// Device inventory name.
    pub device: String,
    /// Hostname or IP address.
    pub address: String,
    /// Target TCP/UDP port.
    pub port: u16,
    /// JSON-serialized profile `settings`.
    pub settings_json: String,
    /// Expected SSH/TLS host fingerprint when applicable.
    pub host_fingerprint: Option<String>,
}

/// Edit operation kind for a configuration change.
///
/// ```
/// use nos_adapter::backend::ChangeOp;
///
/// assert_ne!(ChangeOp::Create, ChangeOp::Delete);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeOp {
    /// Create a new node.
    Create,
    /// Merge into an existing node.
    Merge,
    /// Replace an existing node.
    Replace,
    /// Delete an existing node (fails if absent).
    Delete,
    /// Remove a node if present.
    Remove,
}

/// Single configuration change sent to `Prepare`.
///
/// Custom `Debug` omits `value_json` to avoid leaking sensitive configuration values in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct Change {
    /// RFC 7951 instance-identifier path.
    pub path: String,
    /// Operation kind.
    pub op: ChangeOp,
    /// RFC 7951 JSON value (empty for `Delete`/`Remove`).
    pub value_json: String,
    /// Deterministic application order index.
    pub order: u32,
}

impl std::fmt::Debug for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Change")
            .field("path", &self.path)
            .field("op", &self.op)
            .field("value_len", &self.value_json.len())
            .field("order", &self.order)
            .finish()
    }
}

/// Result of `AdapterBackend::prepare`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPlan {
    /// Opaque prepare token passed to `Commit` or `Abort`.
    pub token: String,
    /// Native steps in exact application order.
    pub plan: Vec<NativeStep>,
    /// `true` when the adapter determined no device change is needed.
    pub nothing_to_do: bool,
    /// Sanitized warnings returned by the adapter.
    pub warnings: Vec<String>,
}

/// Result of `AdapterBackend::commit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOutcome {
    /// Opaque token passed to `Revert` if rollback is needed later.
    pub revert_token: String,
    /// Number of native steps applied.
    pub steps_applied: u32,
}

/// Device configuration fingerprint returned by `AdapterBackend::fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintValue {
    /// Kind of fingerprint returned.
    pub kind: FingerprintKind,
    /// Sanitized signature string.
    pub value: String,
    /// Adapter timestamp in Unix milliseconds.
    pub taken_at_ms: u64,
}

/// Category of an adapter notification.
///
/// ```
/// use nos_adapter::backend::NotificationKind;
///
/// assert_ne!(NotificationKind::Alarm, NotificationKind::Event);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationKind {
    /// Generic event.
    Event,
    /// Device alarm update.
    Alarm,
    /// Out-of-band configuration change detected.
    ConfigChange,
    /// Operational state change.
    State,
}

/// Severity of an adapter notification.
///
/// ```
/// use nos_adapter::backend::NotificationSeverity;
///
/// assert_ne!(NotificationSeverity::Critical, NotificationSeverity::Cleared);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationSeverity {
    /// Indeterminate severity.
    Indeterminate,
    /// Warning severity.
    Warning,
    /// Minor severity.
    Minor,
    /// Major severity.
    Major,
    /// Critical severity.
    Critical,
    /// Cleared alarm.
    Cleared,
}

/// Notification event emitted by an adapter on the `Notifications` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterNotification {
    /// Device inventory name.
    pub device: String,
    /// Per-stream monotonically increasing sequence number.
    pub sequence: u64,
    /// Event timestamp in Unix milliseconds.
    pub time_ms: u64,
    /// Notification category.
    pub kind: NotificationKind,
    /// Notification severity.
    pub severity: NotificationSeverity,
    /// JSON payload (validated against YANG when applicable).
    pub payload_json: String,
    /// Sanitized native message text.
    pub native_text: String,
}

/// Health response returned by `AdapterBackend::ping`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingOutcome {
    /// Adapter timestamp in Unix milliseconds.
    pub adapter_time_ms: u64,
    /// Number of devices currently connected inside this adapter instance.
    pub devices_connected: u32,
}

/// Uniform backend interface implemented by both the gRPC Unix-socket client (`GrpcBackend`)
/// and trusted in-process built-in adapters (`cli`, `tl1`, `restconf`).
pub trait AdapterBackend: Send + Sync {
    /// Queries adapter capabilities and protocol version (`Describe`).
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>>;

    /// Connects and authenticates to a device (`Connect`), passing resolved credentials once.
    fn connect<'a>(
        &'a self,
        target: &'a ConnectionTarget,
        credentials: &'a Credentials,
    ) -> BackendFuture<'a, Result<(), AdapterError>>;

    /// Connects and authenticates to a device using [`CredentialRefs`](crate::credentials::CredentialRefs)
    /// resolved via `env`.
    ///
    /// Backends that support automatic reconnection (such as `GrpcBackend`) override this method
    /// to retain only the environment variable references rather than plaintext secrets at rest,
    /// re-resolving them if a later `NOT_CONNECTED` requires reconnecting.
    fn connect_with_refs<'a>(
        &'a self,
        target: &'a ConnectionTarget,
        refs: &'a crate::credentials::CredentialRefs,
        env: EnvLookupFn,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            let credentials = refs.resolve(&*env)?;
            self.connect(target, &credentials).await
        })
    }

    /// Closes the device session in the adapter (`Disconnect`).
    fn disconnect<'a>(&'a self, device: &'a str) -> BackendFuture<'a, Result<(), AdapterError>>;

    /// Retrieves full or filtered device configuration as RFC 7951 JSON (`GetConfig`).
    fn get_config<'a>(
        &'a self,
        device: &'a str,
        filter: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>>;

    /// Retrieves `config false` state nodes as RFC 7951 JSON (`GetState`).
    fn get_state<'a>(
        &'a self,
        device: &'a str,
        paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>>;

    /// Prepares a transaction or computes a native dry-run plan (`Prepare`).
    fn prepare<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        changes: &'a [Change],
        desired_config_json: Option<&'a str>,
        dry_run: bool,
    ) -> BackendFuture<'a, Result<PreparedPlan, AdapterError>>;

    /// Commits a previously prepared transaction (`Commit`).
    fn commit<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        token: &'a str,
    ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>>;

    /// Idempotently aborts a prepared transaction (`Abort`).
    fn abort<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>>;

    /// Idempotently reverts a previously committed transaction (`Revert`).
    fn revert<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        revert_token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>>;

    /// Reads the current device fingerprint (`Fingerprint`).
    fn fingerprint<'a>(
        &'a self,
        device: &'a str,
    ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>>;

    /// Executes a modeled YANG action (`Action`).
    fn action<'a>(
        &'a self,
        device: &'a str,
        path: &'a str,
        input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>>;

    /// Opens the server-to-client notification stream (`Notifications`).
    fn notifications<'a>(
        &'a self,
        devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>>;

    /// Checks adapter responsiveness (`Ping`).
    fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>>;
}
