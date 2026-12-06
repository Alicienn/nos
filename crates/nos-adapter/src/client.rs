//! gRPC Unix-socket client implementing [`AdapterBackend`] (`nos.adapter.v1`).

use std::collections::HashMap;
use std::future::Future;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Status};

use crate::backend::{
    AdapterBackend, AdapterNotification, BackendFuture, Capabilities, Change, ChangeOp,
    CommitOutcome, ConnectionTarget, FingerprintKind, FingerprintValue, NativeStep,
    NotificationKind, NotificationSeverity, NotificationStream, PingOutcome, PreparedPlan,
    RollbackStrategy,
};
use crate::credentials::Credentials;
use crate::errors::{AdapterEffect, AdapterError};
use crate::protocol::v1;
use crate::protocol::v1::adapter_client::AdapterClient;
use crate::protocol::{
    MAX_ADAPTER_NAME_BYTES, MAX_CHANGES_LIMIT, MAX_ERROR_MESSAGE_BYTES, MAX_FINGERPRINT_BYTES,
    MAX_NATIVE_LANGUAGE_BYTES, MAX_NOTIFICATION_PAYLOAD_BYTES, MAX_PATH_BYTES, MAX_PLAN_STEPS,
    MAX_SETTINGS_SCHEMA_BYTES, MAX_SOCKET_PATH_BYTES, MAX_STEP_TEXT_BYTES, MAX_TOKEN_BYTES,
    MAX_WARNING_BYTES, MAX_WARNINGS, PROTOCOL_VERSION, RpcDeadlines, TOKEN_METADATA, sanitize_text,
};

/// Maximum UTF-8 byte length of a device name echoed by an adapter in a notification.
const MAX_DEVICE_BYTES: usize = 256;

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

/// Adds the per-launch token to the metadata of every call.
#[derive(Clone)]
struct TokenInterceptor(MetadataValue<Ascii>);

impl Interceptor for TokenInterceptor {
    fn call(&mut self, mut request: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        request
            .metadata_mut()
            .insert(TOKEN_METADATA, self.0.clone());
        Ok(request)
    }
}

type Service = InterceptedService<Channel, TokenInterceptor>;

/// The RPCs of the service, with their deadline and the effect of losing the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rpc {
    Describe,
    Connect,
    Disconnect,
    GetConfig,
    GetState,
    Prepare,
    Commit,
    Abort,
    Revert,
    Fingerprint,
    Action,
    Notifications,
    Ping,
}

impl Rpc {
    fn name(self) -> &'static str {
        match self {
            Self::Describe => "Describe",
            Self::Connect => "Connect",
            Self::Disconnect => "Disconnect",
            Self::GetConfig => "GetConfig",
            Self::GetState => "GetState",
            Self::Prepare => "Prepare",
            Self::Commit => "Commit",
            Self::Abort => "Abort",
            Self::Revert => "Revert",
            Self::Fingerprint => "Fingerprint",
            Self::Action => "Action",
            Self::Notifications => "Notifications",
            Self::Ping => "Ping",
        }
    }

    fn deadline(self, deadlines: &RpcDeadlines) -> Duration {
        match self {
            Self::Describe => deadlines.describe,
            Self::Connect => deadlines.connect,
            Self::Disconnect => deadlines.disconnect,
            Self::GetConfig => deadlines.get_config,
            Self::GetState => deadlines.get_state,
            Self::Prepare => deadlines.prepare,
            Self::Commit => deadlines.commit,
            Self::Abort => deadlines.abort,
            Self::Revert => deadlines.revert,
            Self::Fingerprint => deadlines.fingerprint,
            Self::Action => deadlines.action,
            Self::Notifications => deadlines.notifications_open,
            Self::Ping => deadlines.ping,
        }
    }

    /// Effect on the device when the answer to this call is lost (timeout, transport loss).
    fn loss_effect(self) -> AdapterEffect {
        match self {
            Self::Commit | Self::Revert | Self::Action => AdapterEffect::Uncertain,
            Self::Describe
            | Self::Connect
            | Self::Disconnect
            | Self::GetConfig
            | Self::GetState
            | Self::Prepare
            | Self::Abort
            | Self::Fingerprint
            | Self::Notifications
            | Self::Ping => AdapterEffect::Unchanged,
        }
    }
}

type EnvReader = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

enum SessionCredentials {
    Direct(Credentials),
    Refs {
        refs: crate::credentials::CredentialRefs,
        env: EnvReader,
    },
}

/// What is needed to replay `Connect` after a `NOT_CONNECTED` answer.
struct Session {
    target: ConnectionTarget,
    credentials: SessionCredentials,
}

const MAX_REVERT_HINTS: usize = 256;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// gRPC Unix-socket client implementing [`AdapterBackend`].
///
/// Enforces token metadata on every RPC, bounded sizes, text sanitization, per-RPC deadlines,
/// and a single `Connect` + retry on `NOT_CONNECTED` for idempotent read/prepare RPCs only.
pub struct GrpcBackend {
    client: AdapterClient<Service>,
    config: GrpcClientConfig,
    /// Declared `max_changes_per_prepare` (0 until `describe` has been called).
    max_changes: AtomicU32,
    sessions: Mutex<HashMap<String, Session>>,
    tx_reverts: Mutex<HashMap<(String, String), String>>,
    dropped: Arc<AtomicU64>,
}

impl std::fmt::Debug for GrpcBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcBackend")
            .field("socket_path", &self.config.socket_path)
            .finish_non_exhaustive()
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
    pub async fn connect(config: GrpcClientConfig) -> Result<Self, AdapterError> {
        let path = validate_socket_path(&config.socket_path)?;
        let token: MetadataValue<Ascii> = match config.token.parse() {
            Ok(value) if !config.token.is_empty() => value,
            _ => {
                return Err(AdapterError::InvalidData {
                    reason: "the adapter token is empty or is not printable ASCII".to_owned(),
                });
            }
        };
        let mut token = token;
        token.set_sensitive(true);

        // The URI is a placeholder required by tonic: the connector below only dials the socket.
        let endpoint = Endpoint::from_static("http://adapter.invalid");
        let dial = path.clone();
        let connector = tower::service_fn(move |_: Uri| {
            let dial = dial.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(dial).await?)) }
        });
        let deadline = config.deadlines.connect;
        let channel = match tokio::time::timeout(
            deadline,
            endpoint.connect_with_connector(connector),
        )
        .await
        {
            Ok(Ok(channel)) => channel,
            Ok(Err(error)) => {
                return Err(AdapterError::Unavailable {
                    reason: sanitize_text(
                        &format!("cannot reach the adapter socket: {error}"),
                        MAX_ERROR_MESSAGE_BYTES,
                        false,
                    ),
                    effect: AdapterEffect::Unchanged,
                });
            }
            Err(_) => {
                return Err(AdapterError::Timeout {
                    operation: "connect to the adapter socket".to_owned(),
                    duration: deadline,
                    effect: AdapterEffect::Unchanged,
                });
            }
        };
        let client = AdapterClient::new(InterceptedService::new(channel, TokenInterceptor(token)))
            .max_decoding_message_size(config.max_message_bytes)
            .max_encoding_message_size(config.max_message_bytes);
        tracing::debug!(target: "nos_adapter::client", "adapter socket connected");
        Ok(Self {
            client,
            config,
            max_changes: AtomicU32::new(0),
            sessions: Mutex::new(HashMap::new()),
            tx_reverts: Mutex::new(HashMap::new()),
            dropped: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Returns the number of dropped notifications due to stream buffer overflow.
    pub fn dropped_notifications(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Returns the configured deadline for a given RPC name (case-insensitive, `_` ignored,
    /// e.g. `"get_config"` or `"GetConfig"`). An unknown name gets the `Ping` deadline.
    pub fn deadline_for(&self, rpc: &str) -> Duration {
        let normalized: String = rpc
            .chars()
            .filter(|c| *c != '_')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let known = match normalized.as_str() {
            "describe" => Rpc::Describe,
            "connect" => Rpc::Connect,
            "disconnect" => Rpc::Disconnect,
            "getconfig" => Rpc::GetConfig,
            "getstate" => Rpc::GetState,
            "prepare" => Rpc::Prepare,
            "commit" => Rpc::Commit,
            "abort" => Rpc::Abort,
            "revert" => Rpc::Revert,
            "fingerprint" => Rpc::Fingerprint,
            "action" => Rpc::Action,
            "notifications" => Rpc::Notifications,
            _ => Rpc::Ping,
        };
        known.deadline(&self.config.deadlines)
    }

    /// Runs one RPC under its deadline and maps transport statuses to typed errors.
    async fn invoke<T>(
        &self,
        rpc: Rpc,
        call: impl Future<Output = Result<tonic::Response<T>, Status>>,
    ) -> Result<T, AdapterError> {
        let deadline = rpc.deadline(&self.config.deadlines);
        match tokio::time::timeout(deadline, call).await {
            Ok(Ok(response)) => Ok(response.into_inner()),
            Ok(Err(status)) => Err(map_status(
                &status,
                rpc,
                deadline,
                self.config.max_message_bytes,
            )),
            Err(_) => Err(AdapterError::Timeout {
                operation: rpc.name().to_owned(),
                duration: deadline,
                effect: rpc.loss_effect(),
            }),
        }
    }

    /// Converts the `fault` field of a response into a typed error.
    fn check_fault(
        &self,
        rpc: Rpc,
        device: &str,
        fault: Option<v1::AdapterFault>,
    ) -> Result<(), AdapterError> {
        match fault {
            None => Ok(()),
            Some(fault) => Err(map_fault(
                &fault,
                rpc,
                device,
                rpc.deadline(&self.config.deadlines),
            )),
        }
    }

    /// Replays `op` once after a `Connect` when it fails with `NOT_CONNECTED`.
    /// Only for calls without effect on the device.
    async fn replay_once<T, F, Fut>(&self, device: &str, op: F) -> Result<T, AdapterError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T, AdapterError>>,
    {
        match op().await {
            Err(first @ AdapterError::NotConnected { .. }) => {
                enum ReconnectCreds {
                    Direct(Credentials),
                    Refs(crate::credentials::CredentialRefs, EnvReader),
                }
                let session = {
                    let sessions = locked(&self.sessions);
                    sessions.get(device).map(|s| {
                        let creds = match &s.credentials {
                            SessionCredentials::Direct(c) => ReconnectCreds::Direct(c.duplicate()),
                            SessionCredentials::Refs { refs, env } => {
                                ReconnectCreds::Refs(refs.clone(), Arc::clone(env))
                            }
                        };
                        (s.target.clone(), creds)
                    })
                };
                let Some((target, creds)) = session else {
                    return Err(first);
                };
                let credentials = match creds {
                    ReconnectCreds::Direct(c) => c,
                    ReconnectCreds::Refs(refs, env) => refs.resolve(&*env)?,
                };
                tracing::debug!(target: "nos_adapter::client", device = %device, "NOT_CONNECTED: reconnecting once");
                self.connect_rpc(&target, &credentials).await?;
                drop(credentials);
                op().await
            }
            other => other,
        }
    }

    async fn connect_rpc(
        &self,
        target: &ConnectionTarget,
        credentials: &Credentials,
    ) -> Result<(), AdapterError> {
        let secrets = credentials
            .secrets()
            .iter()
            .map(|(key, value)| (key.clone(), value.as_bytes().to_vec()))
            .collect();
        let request = v1::ConnectRequest {
            device: target.device.clone(),
            address: target.address.clone(),
            port: u32::from(target.port),
            settings_json: target.settings_json.clone(),
            credentials: Some(v1::Credentials {
                username: credentials.username().to_owned(),
                secrets,
            }),
        };
        let mut client = self.client.clone();
        let response = self.invoke(Rpc::Connect, client.connect(request)).await?;
        self.check_fault(Rpc::Connect, &target.device, response.fault)
    }

    async fn get_config_once(
        &self,
        device: &str,
        filter: &[String],
    ) -> Result<String, AdapterError> {
        check_paths(filter)?;
        let request = v1::GetConfigRequest {
            device: device.to_owned(),
            filter: filter.to_vec(),
        };
        let mut client = self.client.clone();
        let response = self
            .invoke(Rpc::GetConfig, client.get_config(request))
            .await?;
        self.check_fault(Rpc::GetConfig, device, response.fault)?;
        check_json("GetConfig data", &response.data_json)?;
        Ok(response.data_json)
    }

    async fn get_state_once(&self, device: &str, paths: &[String]) -> Result<String, AdapterError> {
        check_paths(paths)?;
        let request = v1::GetStateRequest {
            device: device.to_owned(),
            paths: paths.to_vec(),
        };
        let mut client = self.client.clone();
        let response = self
            .invoke(Rpc::GetState, client.get_state(request))
            .await?;
        self.check_fault(Rpc::GetState, device, response.fault)?;
        check_json("GetState data", &response.data_json)?;
        Ok(response.data_json)
    }

    async fn prepare_once(
        &self,
        request: v1::PrepareRequest,
    ) -> Result<PreparedPlan, AdapterError> {
        let device = request.device.clone();
        let mut client = self.client.clone();
        let response = self.invoke(Rpc::Prepare, client.prepare(request)).await?;
        self.check_fault(Rpc::Prepare, &device, response.fault)?;
        check_len("prepare token", response.token.len(), MAX_TOKEN_BYTES)?;
        check_len("plan steps", response.plan.len(), MAX_PLAN_STEPS)?;
        check_len("prepare warnings", response.warnings.len(), MAX_WARNINGS)?;
        let plan = response
            .plan
            .into_iter()
            .map(|step| NativeStep {
                text: sanitize_text(&step.text, MAX_STEP_TEXT_BYTES, true),
                sensitive: step.sensitive,
            })
            .collect();
        let warnings = response
            .warnings
            .iter()
            .map(|w| sanitize_text(w, MAX_WARNING_BYTES, false))
            .collect();
        Ok(PreparedPlan {
            token: response.token,
            plan,
            nothing_to_do: response.nothing_to_do,
            warnings,
        })
    }

    async fn fingerprint_once(&self, device: &str) -> Result<FingerprintValue, AdapterError> {
        let request = v1::FingerprintRequest {
            device: device.to_owned(),
        };
        let mut client = self.client.clone();
        let response = self
            .invoke(Rpc::Fingerprint, client.fingerprint(request))
            .await?;
        self.check_fault(Rpc::Fingerprint, device, response.fault)?;
        Ok(FingerprintValue {
            kind: fingerprint_kind(response.kind)?,
            value: sanitize_text(&response.value, MAX_FINGERPRINT_BYTES, false),
            taken_at_ms: response.taken_at_ms,
        })
    }
}

impl AdapterBackend for GrpcBackend {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        Box::pin(async move {
            let mut client = self.client.clone();
            let response = self
                .invoke(Rpc::Describe, client.describe(v1::DescribeRequest {}))
                .await?;
            self.check_fault(Rpc::Describe, "", response.fault)?;
            let Some(caps) = response.capabilities else {
                return Err(violation("Describe answered without capabilities"));
            };
            if caps.protocol_version != PROTOCOL_VERSION {
                return Err(AdapterError::ProtocolVersion {
                    expected: PROTOCOL_VERSION,
                    received: caps.protocol_version,
                });
            }
            check_len(
                "settings schema",
                caps.settings_schema_json.len(),
                MAX_SETTINGS_SCHEMA_BYTES,
            )?;
            if !caps.settings_schema_json.is_empty() {
                check_json("settings schema", &caps.settings_schema_json)?;
            }
            let capabilities = Capabilities {
                protocol_version: caps.protocol_version,
                adapter_name: sanitize_text(&caps.adapter_name, MAX_ADAPTER_NAME_BYTES, false),
                adapter_version: sanitize_text(
                    &caps.adapter_version,
                    MAX_ADAPTER_NAME_BYTES,
                    false,
                ),
                atomic_commit: caps.atomic_commit,
                rollback: rollback_strategy(caps.rollback)?,
                fingerprint: fingerprint_kind(caps.fingerprint)?,
                fingerprint_cheap: caps.fingerprint_cheap,
                notifications: caps.notifications,
                state_data: caps.state_data,
                actions: caps.actions,
                needs_full_config: caps.needs_full_config,
                max_changes_per_prepare: caps.max_changes_per_prepare,
                native_plan_language: sanitize_text(
                    &caps.native_plan_language,
                    MAX_NATIVE_LANGUAGE_BYTES,
                    false,
                ),
                settings_schema_json: caps.settings_schema_json,
            };
            self.max_changes
                .store(capabilities.max_changes_per_prepare, Ordering::Relaxed);
            Ok(capabilities)
        })
    }

    fn connect<'a>(
        &'a self,
        target: &'a ConnectionTarget,
        credentials: &'a Credentials,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            self.connect_rpc(target, credentials).await?;
            locked(&self.sessions).insert(
                target.device.clone(),
                Session {
                    target: target.clone(),
                    credentials: SessionCredentials::Direct(credentials.duplicate()),
                },
            );
            Ok(())
        })
    }

    fn connect_with_refs<'a>(
        &'a self,
        target: &'a ConnectionTarget,
        refs: &'a crate::credentials::CredentialRefs,
        env: EnvReader,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            let credentials = refs.resolve(&*env)?;
            self.connect_rpc(target, &credentials).await?;
            drop(credentials);
            locked(&self.sessions).insert(
                target.device.clone(),
                Session {
                    target: target.clone(),
                    credentials: SessionCredentials::Refs {
                        refs: refs.clone(),
                        env,
                    },
                },
            );
            Ok(())
        })
    }

    fn disconnect<'a>(&'a self, device: &'a str) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            // The caller no longer wants this device: forget how to reconnect it.
            locked(&self.sessions).remove(device);
            let request = v1::DisconnectRequest {
                device: device.to_owned(),
            };
            let mut client = self.client.clone();
            let response = self
                .invoke(Rpc::Disconnect, client.disconnect(request))
                .await?;
            self.check_fault(Rpc::Disconnect, device, response.fault)
        })
    }

    fn get_config<'a>(
        &'a self,
        device: &'a str,
        filter: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move {
            self.replay_once(device, || self.get_config_once(device, filter))
                .await
        })
    }

    fn get_state<'a>(
        &'a self,
        device: &'a str,
        paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move {
            self.replay_once(device, || self.get_state_once(device, paths))
                .await
        })
    }

    fn prepare<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        changes: &'a [Change],
        desired_config_json: Option<&'a str>,
        dry_run: bool,
    ) -> BackendFuture<'a, Result<PreparedPlan, AdapterError>> {
        Box::pin(async move {
            let declared = self.max_changes.load(Ordering::Relaxed);
            let maximum = if declared == 0 {
                MAX_CHANGES_LIMIT
            } else {
                usize::try_from(declared)
                    .unwrap_or(MAX_CHANGES_LIMIT)
                    .min(MAX_CHANGES_LIMIT)
            };
            check_len("changes per prepare", changes.len(), maximum)?;
            for change in changes {
                check_len("change path", change.path.len(), MAX_PATH_BYTES)?;
            }
            let request = v1::PrepareRequest {
                device: device.to_owned(),
                transaction_id: transaction_id.to_owned(),
                changes: changes
                    .iter()
                    .map(|c| v1::Change {
                        path: c.path.clone(),
                        op: wire_op(c.op) as i32,
                        value_json: c.value_json.clone(),
                        order: c.order,
                    })
                    .collect(),
                desired_config_json: desired_config_json.unwrap_or_default().to_owned(),
                dry_run,
            };
            self.replay_once(device, || self.prepare_once(request.clone()))
                .await
        })
    }

    fn commit<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        token: &'a str,
    ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>> {
        Box::pin(async move {
            // Never replayed: a lost answer leaves the device in an unknown state.
            let request = v1::CommitRequest {
                device: device.to_owned(),
                transaction_id: transaction_id.to_owned(),
                token: token.to_owned(),
            };
            let mut client = self.client.clone();
            let response = self.invoke(Rpc::Commit, client.commit(request)).await?;
            if response.fault.is_some() {
                if !response.revert_token.is_empty()
                    && response.revert_token.len() <= MAX_TOKEN_BYTES
                {
                    let mut map = locked(&self.tx_reverts);
                    if map.len() >= MAX_REVERT_HINTS {
                        map.clear();
                    }
                    map.insert(
                        (device.to_owned(), transaction_id.to_owned()),
                        response.revert_token.clone(),
                    );
                }
            } else {
                locked(&self.tx_reverts).remove(&(device.to_owned(), transaction_id.to_owned()));
            }
            self.check_fault(Rpc::Commit, device, response.fault)?;
            check_len("revert token", response.revert_token.len(), MAX_TOKEN_BYTES)?;
            Ok(CommitOutcome {
                revert_token: response.revert_token,
                steps_applied: response.steps_applied,
            })
        })
    }

    fn abort<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            let request = v1::AbortRequest {
                device: device.to_owned(),
                transaction_id: transaction_id.to_owned(),
                token: token.to_owned(),
            };
            let mut client = self.client.clone();
            let response = self.invoke(Rpc::Abort, client.abort(request)).await?;
            self.check_fault(Rpc::Abort, device, response.fault)
        })
    }

    fn revert<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        revert_token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            let effective_token = if revert_token.is_empty() {
                locked(&self.tx_reverts)
                    .get(&(device.to_owned(), transaction_id.to_owned()))
                    .cloned()
                    .unwrap_or_default()
            } else {
                revert_token.to_owned()
            };
            let request = v1::RevertRequest {
                device: device.to_owned(),
                transaction_id: transaction_id.to_owned(),
                revert_token: effective_token,
            };
            let mut client = self.client.clone();
            let response = self.invoke(Rpc::Revert, client.revert(request)).await?;
            self.check_fault(Rpc::Revert, device, response.fault)
        })
    }

    fn fingerprint<'a>(
        &'a self,
        device: &'a str,
    ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>> {
        Box::pin(async move {
            self.replay_once(device, || self.fingerprint_once(device))
                .await
        })
    }

    fn action<'a>(
        &'a self,
        device: &'a str,
        path: &'a str,
        input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move {
            check_len("action path", path.len(), MAX_PATH_BYTES)?;
            let request = v1::ActionRequest {
                device: device.to_owned(),
                path: path.to_owned(),
                input_json: input_json.to_owned(),
            };
            let mut client = self.client.clone();
            let response = self.invoke(Rpc::Action, client.action(request)).await?;
            self.check_fault(Rpc::Action, device, response.fault)?;
            check_json("Action output", &response.output_json)?;
            Ok(response.output_json)
        })
    }

    fn notifications<'a>(
        &'a self,
        devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        Box::pin(async move {
            let request = v1::NotificationsRequest {
                devices: devices.to_vec(),
            };
            let mut client = self.client.clone();
            let mut stream = self
                .invoke(Rpc::Notifications, client.notifications(request))
                .await?;
            let (sender, receiver) =
                tokio::sync::mpsc::channel(self.config.notification_buffer.max(1));
            let dropped = Arc::clone(&self.dropped);
            let max_bytes = self.config.max_message_bytes;
            let deadline = self.config.deadlines.notifications_open;
            tokio::spawn(async move {
                loop {
                    let next = tokio::select! {
                        () = sender.closed() => break,
                        next = stream.message() => next,
                    };
                    let item = match next {
                        Ok(Some(notification)) => convert_notification(notification),
                        Ok(None) => break,
                        Err(status) => {
                            let error =
                                map_status(&status, Rpc::Notifications, deadline, max_bytes);
                            let _ = sender.try_send(Err(error));
                            break;
                        }
                    };
                    match sender.try_send(item) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
            });
            let boxed: NotificationStream = Box::pin(ReceiverStream::new(receiver));
            Ok(boxed)
        })
    }

    fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>> {
        Box::pin(async move {
            let mut client = self.client.clone();
            let response = self
                .invoke(Rpc::Ping, client.ping(v1::PingRequest {}))
                .await?;
            Ok(PingOutcome {
                adapter_time_ms: response.adapter_time_ms,
                devices_connected: response.devices_connected,
            })
        })
    }
}

// ------------------------------------------------------------------ helpers

fn violation(reason: &str) -> AdapterError {
    AdapterError::ProtocolViolation {
        reason: sanitize_text(reason, MAX_ERROR_MESSAGE_BYTES, false),
        effect: AdapterEffect::Uncertain,
    }
}

/// Checks the socket address: an absolute Unix path of at most 107 bytes, nothing else.
fn validate_socket_path(path: &std::path::Path) -> Result<PathBuf, AdapterError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.first() != Some(&b'/') || bytes.contains(&0) {
        return Err(AdapterError::InvalidData {
            reason: "the adapter address must be an absolute Unix socket path".to_owned(),
        });
    }
    check_len("socket path", bytes.len(), MAX_SOCKET_PATH_BYTES)?;
    Ok(path.to_path_buf())
}

fn check_len(limit: &str, value: usize, maximum: usize) -> Result<(), AdapterError> {
    if value > maximum {
        return Err(AdapterError::LimitExceeded {
            limit: limit.to_owned(),
            value,
            maximum,
        });
    }
    Ok(())
}

fn check_paths(paths: &[String]) -> Result<(), AdapterError> {
    paths
        .iter()
        .try_for_each(|p| check_len("path", p.len(), MAX_PATH_BYTES))
}

/// Verifies that `text` is well-formed JSON (syntax only, nothing is kept).
fn check_json(what: &str, text: &str) -> Result<(), AdapterError> {
    match serde_json::from_str::<serde::de::IgnoredAny>(text) {
        Ok(_) => Ok(()),
        Err(error) => Err(violation(&format!("{what} is not valid JSON: {error}"))),
    }
}

fn wire_op(op: ChangeOp) -> v1::ChangeOp {
    match op {
        ChangeOp::Create => v1::ChangeOp::Create,
        ChangeOp::Merge => v1::ChangeOp::Merge,
        ChangeOp::Replace => v1::ChangeOp::Replace,
        ChangeOp::Delete => v1::ChangeOp::Delete,
        ChangeOp::Remove => v1::ChangeOp::Remove,
    }
}

fn rollback_strategy(value: i32) -> Result<RollbackStrategy, AdapterError> {
    match v1::RollbackStrategy::try_from(value) {
        Ok(v1::RollbackStrategy::None) => Ok(RollbackStrategy::None),
        Ok(v1::RollbackStrategy::Native) => Ok(RollbackStrategy::Native),
        Ok(v1::RollbackStrategy::InverseCommands) => Ok(RollbackStrategy::InverseCommands),
        Ok(v1::RollbackStrategy::SnapshotRestore) => Ok(RollbackStrategy::SnapshotRestore),
        Err(_) => Err(violation("unknown rollback strategy")),
    }
}

fn fingerprint_kind(value: i32) -> Result<FingerprintKind, AdapterError> {
    match v1::FingerprintKind::try_from(value) {
        Ok(v1::FingerprintKind::None) => Ok(FingerprintKind::None),
        Ok(v1::FingerprintKind::HashOfConfig) => Ok(FingerprintKind::HashOfConfig),
        Ok(v1::FingerprintKind::DeviceSignature) => Ok(FingerprintKind::DeviceSignature),
        Err(_) => Err(violation("unknown fingerprint kind")),
    }
}

fn convert_notification(n: v1::Notification) -> Result<AdapterNotification, AdapterError> {
    let kind = match v1::NotificationKind::try_from(n.kind) {
        Ok(v1::NotificationKind::Event) => NotificationKind::Event,
        Ok(v1::NotificationKind::Alarm) => NotificationKind::Alarm,
        Ok(v1::NotificationKind::ConfigChange) => NotificationKind::ConfigChange,
        Ok(v1::NotificationKind::State) => NotificationKind::State,
        Ok(v1::NotificationKind::Unspecified) | Err(_) => {
            return Err(violation("notification of unknown kind"));
        }
    };
    let severity = match v1::NotificationSeverity::try_from(n.severity) {
        Ok(v1::NotificationSeverity::Indeterminate) => NotificationSeverity::Indeterminate,
        Ok(v1::NotificationSeverity::Warning) => NotificationSeverity::Warning,
        Ok(v1::NotificationSeverity::Minor) => NotificationSeverity::Minor,
        Ok(v1::NotificationSeverity::Major) => NotificationSeverity::Major,
        Ok(v1::NotificationSeverity::Critical) => NotificationSeverity::Critical,
        Ok(v1::NotificationSeverity::Cleared) => NotificationSeverity::Cleared,
        Err(_) => return Err(violation("notification of unknown severity")),
    };
    check_len(
        "notification payload",
        n.payload_json.len(),
        MAX_NOTIFICATION_PAYLOAD_BYTES,
    )?;
    if !n.payload_json.is_empty() {
        check_json("notification payload", &n.payload_json)?;
    }
    Ok(AdapterNotification {
        device: sanitize_text(&n.device, MAX_DEVICE_BYTES, false),
        sequence: n.sequence,
        time_ms: n.time_ms,
        kind,
        severity,
        payload_json: n.payload_json,
        native_text: sanitize_text(&n.native_text, MAX_STEP_TEXT_BYTES, false),
    })
}

/// Maps a gRPC status (protocol or transport fault) to a typed error. The adapter's own status
/// message is never echoed for authentication failures.
fn map_status(status: &Status, rpc: Rpc, deadline: Duration, max_message: usize) -> AdapterError {
    let loss = rpc.loss_effect();
    let text = sanitize_text(status.message(), MAX_ERROR_MESSAGE_BYTES, false);
    match status.code() {
        Code::Unauthenticated | Code::PermissionDenied => AdapterError::AuthRejected {
            reason: format!("the adapter refused the token on {}", rpc.name()),
        },
        Code::DeadlineExceeded => AdapterError::Timeout {
            operation: rpc.name().to_owned(),
            duration: deadline,
            effect: loss,
        },
        Code::ResourceExhausted | Code::OutOfRange => AdapterError::LimitExceeded {
            limit: "message size".to_owned(),
            value: max_message.saturating_add(1),
            maximum: max_message,
        },
        Code::Unavailable | Code::Cancelled | Code::Unknown | Code::Aborted => {
            AdapterError::Unavailable {
                reason: format!("{}: {text}", rpc.name()),
                effect: loss,
            }
        }
        code => AdapterError::ProtocolViolation {
            reason: format!("{}: gRPC status {code:?}: {text}", rpc.name()),
            effect: if loss == AdapterEffect::Unchanged {
                AdapterEffect::Unchanged
            } else {
                AdapterEffect::Uncertain
            },
        },
    }
}

/// Maps a business or device fault carried in a response to a typed error.
fn map_fault(fault: &v1::AdapterFault, rpc: Rpc, device: &str, deadline: Duration) -> AdapterError {
    let message = sanitize_text(&fault.message, MAX_ERROR_MESSAGE_BYTES, false);
    let device = device.to_owned();
    let effect = match v1::FaultEffect::try_from(fault.effect) {
        Ok(v1::FaultEffect::Unchanged) => AdapterEffect::Unchanged,
        Ok(v1::FaultEffect::Modified) => AdapterEffect::Modified,
        Ok(v1::FaultEffect::Uncertain) | Err(_) => AdapterEffect::Uncertain,
    };
    match v1::FaultCode::try_from(fault.code) {
        Ok(v1::FaultCode::Unreachable) => AdapterError::Unreachable {
            device,
            reason: message,
        },
        Ok(v1::FaultCode::AuthFailed) => AdapterError::AuthFailed {
            device,
            reason: message,
        },
        Ok(v1::FaultCode::Timeout) => AdapterError::Timeout {
            operation: rpc.name().to_owned(),
            duration: deadline,
            effect,
        },
        Ok(v1::FaultCode::RejectedByDevice) => AdapterError::RejectedByDevice {
            device,
            message,
            effect,
        },
        Ok(v1::FaultCode::Validation) => AdapterError::Validation { device, message },
        Ok(v1::FaultCode::Conflict) => AdapterError::Conflict { device, message },
        Ok(v1::FaultCode::NotSupported) if rpc == Rpc::Revert => {
            AdapterError::RevertUnsupported { device }
        }
        Ok(v1::FaultCode::NotSupported) => AdapterError::NotSupported {
            operation: rpc.name().to_owned(),
        },
        Ok(v1::FaultCode::NotConnected) => AdapterError::NotConnected { device },
        Ok(v1::FaultCode::Internal) => AdapterError::Internal { message, effect },
        Ok(v1::FaultCode::Unspecified) | Err(_) => AdapterError::ProtocolViolation {
            reason: format!("{}: fault without a known code: {message}", rpc.name()),
            effect,
        },
    }
}

#[cfg(test)]
mod south_audit_tests {
    use super::*;
    use crate::credentials::CredentialRefs;
    use crate::mock::{MockAdapter, MockScript};
    use crate::protocol::RPC_DEADLINES;

    #[tokio::test]
    async fn south16_connect_with_refs_reresolves_rotated_secrets_on_not_connected() {
        let script_yaml = r#"
capabilities:
  adapter_name: mock
  adapter_version: "1.0.0"
  rollback: INVERSE_COMMANDS
devices:
  r1:
    config: {}
fail_points:
  - rpc: GetConfig
    device: r1
    nth: 1
    fault:
      code: NOT_CONNECTED
      message: session dropped
      effect: UNCHANGED
"#;
        let script_res: Result<MockScript, _> = yaml_serde::from_str(script_yaml);
        assert!(script_res.is_ok());
        let Ok(script) = script_res else {
            return;
        };
        let sock_dir = std::env::temp_dir();
        let token = "11".repeat(32);
        let mock_res = MockAdapter::spawn_in_process(&sock_dir, &token, script).await;
        assert!(mock_res.is_ok());
        let Ok(mock) = mock_res else {
            return;
        };

        let cfg = GrpcClientConfig {
            socket_path: mock.socket_path().to_path_buf(),
            token,
            max_message_bytes: crate::protocol::MAX_MESSAGE_BYTES,
            deadlines: RPC_DEADLINES,
            notification_buffer: 32,
        };
        let backend_res = GrpcBackend::connect(cfg).await;
        assert!(backend_res.is_ok());
        let Ok(backend) = backend_res else {
            return;
        };

        let mut refs = CredentialRefs {
            username_var: Some("SOUTH16_USER".into()),
            ..Default::default()
        };
        refs.secret_vars
            .insert("password".into(), "SOUTH16_PASS".into());

        let current_user = Arc::new(Mutex::new("user-v1".to_owned()));
        let current_pass = Arc::new(Mutex::new("pass-v1".to_owned()));
        let u_ref = Arc::clone(&current_user);
        let p_ref = Arc::clone(&current_pass);
        let env: EnvReader = Arc::new(move |name: &str| match name {
            "SOUTH16_USER" => u_ref.lock().ok().map(|g| g.clone()),
            "SOUTH16_PASS" => p_ref.lock().ok().map(|g| g.clone()),
            _ => None,
        });

        let target = ConnectionTarget {
            device: "r1".into(),
            address: "10.0.0.1".into(),
            port: 830,
            settings_json: "{}".into(),
            host_fingerprint: None,
        };
        assert!(backend.connect_with_refs(&target, &refs, env).await.is_ok());

        // Verify `sessions` holds `Refs`, NOT plaintext `Direct(Credentials)`.
        {
            let sessions = locked(&backend.sessions);
            assert!(matches!(
                sessions.get("r1").map(|s| &s.credentials),
                Some(SessionCredentials::Refs { .. })
            ));
        }

        // Rotate username/password in the environment source, then trigger NOT_CONNECTED on GetConfig.
        if let Ok(mut u) = current_user.lock() {
            *u = "user-v2".to_owned();
        }
        if let Ok(mut p) = current_pass.lock() {
            *p = "pass-v2".to_owned();
        }
        let data = backend.get_config("r1", &[]).await;
        assert_eq!(data.as_deref(), Ok("{}"));

        let connects: Vec<_> = mock
            .journal()
            .into_iter()
            .filter(|e| e.rpc == "Connect")
            .collect();
        assert_eq!(connects.len(), 2);
        assert_eq!(
            connects[0].args.get("username").and_then(|v| v.as_str()),
            Some("user-v1")
        );
        assert_eq!(
            connects[1].args.get("username").and_then(|v| v.as_str()),
            Some("user-v2"),
            "reconnect after NOT_CONNECTED must re-resolve rotated CredentialRefs"
        );
        mock.stop().await;
    }

    #[tokio::test]
    async fn south01_mock_and_grpc_reject_empty_revert_token_after_succeeded_commit() {
        use crate::backend::{Change, ChangeOp};

        let script_yaml = r#"
capabilities:
  adapter_name: mock
  adapter_version: "1.0.0"
  rollback: INVERSE_COMMANDS
devices:
  r1:
    config: {}
"#;
        let script_res: Result<MockScript, _> = yaml_serde::from_str(script_yaml);
        assert!(script_res.is_ok());
        let Ok(script) = script_res else {
            return;
        };
        let sock_dir = std::env::temp_dir();
        let token = "22".repeat(32);
        let mock_res = MockAdapter::spawn_in_process(&sock_dir, &token, script).await;
        assert!(mock_res.is_ok());
        let Ok(mock) = mock_res else {
            return;
        };
        let cfg = GrpcClientConfig {
            socket_path: mock.socket_path().to_path_buf(),
            token,
            max_message_bytes: crate::protocol::MAX_MESSAGE_BYTES,
            deadlines: RPC_DEADLINES,
            notification_buffer: 32,
        };
        let backend_res = GrpcBackend::connect(cfg).await;
        assert!(backend_res.is_ok());
        let Ok(backend) = backend_res else {
            mock.stop().await;
            return;
        };
        let target = ConnectionTarget {
            device: "r1".into(),
            address: "10.0.0.1".into(),
            port: 830,
            settings_json: "{}".into(),
            host_fingerprint: None,
        };
        assert!(
            AdapterBackend::connect(&backend, &target, &Credentials::with_username("admin"))
                .await
                .is_ok()
        );
        let changes = [Change {
            path: "/m:top/a".into(),
            op: ChangeOp::Create,
            value_json: "\"hello\"".into(),
            order: 0,
        }];
        let prep_res = backend.prepare("r1", "tx-ok", &changes, None, false).await;
        assert!(prep_res.is_ok());
        let Ok(prep) = prep_res else {
            mock.stop().await;
            return;
        };
        let commit_res = backend.commit("r1", "tx-ok", &prep.token).await;
        assert!(commit_res.is_ok());
        if let Ok(committed) = commit_res {
            // Empty revert_token MUST be rejected after a succeeded commit!
            let spoof = backend.revert("r1", "tx-ok", "").await;
            assert!(
                spoof.is_err(),
                "empty revert_token must not bypass token check after a succeeded commit"
            );
            // Real revert_token restores config cleanly.
            assert!(
                backend
                    .revert("r1", "tx-ok", &committed.revert_token)
                    .await
                    .is_ok()
            );
        }
        mock.stop().await;
    }
}
