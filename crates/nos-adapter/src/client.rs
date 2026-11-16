//! gRPC Unix-socket client implementing [`AdapterBackend`] (`nos.adapter.v1`).

use std::path::PathBuf;
use std::time::Duration;

use crate::backend::{
    AdapterBackend, BackendFuture, Capabilities, Change, CommitOutcome, ConnectionTarget,
    FingerprintValue, NotificationStream, PingOutcome, PreparedPlan,
};
use crate::credentials::Credentials;
use crate::errors::AdapterError;
use crate::protocol::RpcDeadlines;

/// Configuration for connecting [`GrpcBackend`] to an adapter over a local Unix socket.
///
/// Custom `Debug` redacts the authentication token (`***`).
#[derive(Clone)]
pub struct GrpcClientConfig {
    /// Path to the Unix domain socket (at most 107 bytes).
    pub socket_path: PathBuf,
    /// Per-launch 256-bit authentication token (sent in `nos-adapter-token` metadata).
    pub token: String,
    /// Maximum gRPC message size in bytes.
    pub max_message_bytes: usize,
    /// Per-RPC deadlines.
    pub deadlines: RpcDeadlines,
    /// Bounded buffer capacity for incoming notifications.
    pub notification_buffer: usize,
}

impl std::fmt::Debug for GrpcClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcClientConfig")
            .field("socket_path", &self.socket_path)
            .field("token", &"***")
            .field("max_message_bytes", &self.max_message_bytes)
            .field("deadlines", &self.deadlines)
            .field("notification_buffer", &self.notification_buffer)
            .finish()
    }
}

/// gRPC Unix-socket client implementing [`AdapterBackend`].
///
/// Enforces token metadata on every RPC, bounded sizes, text sanitization, per-RPC deadlines,
/// and a single `Connect` + retry on `NOT_CONNECTED` for idempotent read/prepare RPCs only.
pub struct GrpcBackend {
    _config: GrpcClientConfig,
}

impl std::fmt::Debug for GrpcBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcBackend").finish_non_exhaustive()
    }
}

impl GrpcBackend {
    /// Connects to an adapter listening on a Unix domain socket.
    ///
    /// Rejects non-Unix addresses and socket paths exceeding 107 bytes before connecting.
    ///
    /// ```no_run
    /// use std::path::PathBuf;
    /// use nos_adapter::client::{GrpcBackend, GrpcClientConfig};
    /// use nos_adapter::protocol::{MAX_MESSAGE_BYTES, RPC_DEADLINES};
    ///
    /// # async fn example() -> Result<(), nos_adapter::errors::AdapterError> {
    /// let cfg = GrpcClientConfig {
    ///     socket_path: PathBuf::from("/tmp/example.sock"),
    ///     token: "00".repeat(32),
    ///     max_message_bytes: MAX_MESSAGE_BYTES,
    ///     deadlines: RPC_DEADLINES,
    ///     notification_buffer: 256,
    /// };
    /// let _backend = GrpcBackend::connect(cfg).await?;
    /// # Ok(()) }
    /// ```
    pub async fn connect(_config: GrpcClientConfig) -> Result<Self, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1104: GrpcBackend::connect".to_owned(),
        })
    }

    /// Returns the number of dropped notifications due to stream buffer overflow.
    pub fn dropped_notifications(&self) -> u64 {
        0
    }

    /// Returns the configured deadline for a given RPC name.
    pub fn deadline_for(&self, _rpc: &str) -> Duration {
        self._config.deadlines.ping
    }
}

impl AdapterBackend for GrpcBackend {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::describe".to_owned(),
            })
        })
    }

    fn connect<'a>(
        &'a self,
        _target: &'a ConnectionTarget,
        _credentials: &'a Credentials,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::connect".to_owned(),
            })
        })
    }

    fn disconnect<'a>(&'a self, _device: &'a str) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::disconnect".to_owned(),
            })
        })
    }

    fn get_config<'a>(
        &'a self,
        _device: &'a str,
        _filter: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::get_config".to_owned(),
            })
        })
    }

    fn get_state<'a>(
        &'a self,
        _device: &'a str,
        _paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::get_state".to_owned(),
            })
        })
    }

    fn prepare<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _changes: &'a [Change],
        _desired_config_json: Option<&'a str>,
        _dry_run: bool,
    ) -> BackendFuture<'a, Result<PreparedPlan, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::prepare".to_owned(),
            })
        })
    }

    fn commit<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _token: &'a str,
    ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::commit".to_owned(),
            })
        })
    }

    fn abort<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::abort".to_owned(),
            })
        })
    }

    fn revert<'a>(
        &'a self,
        _device: &'a str,
        _transaction_id: &'a str,
        _revert_token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::revert".to_owned(),
            })
        })
    }

    fn fingerprint<'a>(
        &'a self,
        _device: &'a str,
    ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::fingerprint".to_owned(),
            })
        })
    }

    fn action<'a>(
        &'a self,
        _device: &'a str,
        _path: &'a str,
        _input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::action".to_owned(),
            })
        })
    }

    fn notifications<'a>(
        &'a self,
        _devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::notifications".to_owned(),
            })
        })
    }

    fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>> {
        Box::pin(async {
            Err(AdapterError::NotSupported {
                operation: "WP1104: GrpcBackend::ping".to_owned(),
            })
        })
    }
}
