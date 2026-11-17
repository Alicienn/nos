//! Locked tests of WP1104T: what NOS does with an adapter reached over a Unix socket
//! (`nos_adapter::client::GrpcBackend`, `nos_adapter::credentials::CredentialRefs`).
//!
//! Most tests drive the client against the scripted mock adapter (`MockAdapter::spawn_in_process`).
//! A few need an adapter that says things the mock never says (malformed JSON, control characters,
//! the raw requests as received); they use a small hostile adapter defined in this file.
//! Tokens, device names, transaction identifiers and passwords are random per run. Waits are on
//! events (a response, a stream item) with a wide guard delay, never on a duration threshold.

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nos_adapter::backend::{
    AdapterBackend, AdapterNotification, Change, ChangeOp, ConnectionTarget, FingerprintKind,
    NotificationKind, NotificationSeverity, RollbackStrategy,
};
use nos_adapter::client::{GrpcBackend, GrpcClientConfig};
use nos_adapter::credentials::{CredentialRefs, Credentials};
use nos_adapter::errors::{AdapterEffect, AdapterError};
use nos_adapter::mock::{
    MockAdapter, MockCapabilitiesSpec, MockDeviceSpec, MockFailPoint, MockFaultSpec, MockHandle,
    MockNotificationSpec, MockScript,
};
use nos_adapter::protocol::v1;
use nos_adapter::protocol::v1::adapter_server::{Adapter, AdapterServer};
use nos_adapter::protocol::{MAX_MESSAGE_BYTES, RPC_DEADLINES, RpcDeadlines, TOKEN_METADATA};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};
use tracing_subscriber::layer::SubscriberExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);

// ------------------------------------------------------------------ random values, directories

/// `n` random bytes rendered in lowercase hexadecimal (read from the system random source).
fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Temporary directory (mode 0700, short path), removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> R<Self> {
        let path = std::env::temp_dir().join(format!("gc{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Awaits `future` with the wide guard delay.
async fn guard<T>(future: impl Future<Output = T>) -> R<T> {
    tokio::time::timeout(GUARD, future)
        .await
        .map_err(|_| "guard delay elapsed: the awaited event never happened".into())
}

// ------------------------------------------------------------------ scripts and fixtures

fn fail_point(rpc: &str, nth: u32, code: &str, message: &str, effect: &str) -> MockFailPoint {
    MockFailPoint {
        rpc: rpc.to_owned(),
        device: None,
        nth,
        fault: MockFaultSpec {
            code: code.to_owned(),
            message: message.to_owned(),
            effect: effect.to_owned(),
            retryable: false,
        },
    }
}

/// Script with one device, state data and notifications enabled.
fn script_for(device: &str) -> MockScript {
    let mut devices = BTreeMap::new();
    devices.insert(
        device.to_owned(),
        MockDeviceSpec {
            config: json!({ "example:system": { "name": "initial", "contact": "none" } }),
            state: json!({ "example:system-state": { "uptime": 42 } }),
        },
    );
    MockScript {
        capabilities: MockCapabilitiesSpec {
            state_data: true,
            notifications: true,
            actions: true,
            ..MockCapabilitiesSpec::default()
        },
        devices,
        ..MockScript::default()
    }
}

struct Fx {
    _dir: TestDir,
    handle: MockHandle,
    token: String,
    device: String,
}

async fn fixture_with(edit: impl FnOnce(&mut MockScript)) -> R<Fx> {
    let device = format!("dev-{}", random_hex(4)?);
    let mut script = script_for(&device);
    edit(&mut script);
    let dir = TestDir::new()?;
    let token = random_hex(32)?;
    let handle = MockAdapter::spawn_in_process(dir.path(), &token, script).await?;
    Ok(Fx {
        _dir: dir,
        handle,
        token,
        device,
    })
}

async fn fixture() -> R<Fx> {
    fixture_with(|_| {}).await
}

fn client_config(socket: &Path, token: &str) -> GrpcClientConfig {
    GrpcClientConfig {
        socket_path: socket.to_path_buf(),
        token: token.to_owned(),
        max_message_bytes: MAX_MESSAGE_BYTES,
        deadlines: RPC_DEADLINES,
        notification_buffer: 256,
    }
}

async fn open(fx: &Fx) -> R<GrpcBackend> {
    Ok(GrpcBackend::connect(client_config(fx.handle.socket_path(), &fx.token)).await?)
}

fn target(device: &str) -> ConnectionTarget {
    ConnectionTarget {
        device: device.to_owned(),
        address: "192.0.2.10".to_owned(),
        port: 22,
        settings_json: "{}".to_owned(),
        host_fingerprint: None,
    }
}

fn credentials(username: &str, password: &str) -> Credentials {
    let mut credentials = Credentials::with_username(username);
    credentials.insert_secret("password", password.as_bytes().to_vec());
    credentials
}

fn replace(path: &str, value: &str, order: u32) -> Change {
    Change {
        path: path.to_owned(),
        op: ChangeOp::Replace,
        value_json: format!("\"{value}\""),
        order,
    }
}

fn rename(name: &str) -> Change {
    replace("/example:system/name", name, 0)
}

fn system_name(config_json: &str) -> R<String> {
    let value: Value = serde_json::from_str(config_json)?;
    Ok(value
        .pointer("/example:system/name")
        .and_then(Value::as_str)
        .ok_or("no /example:system/name in the configuration")?
        .to_owned())
}

/// Opens the client, or returns the error raised while opening (the client may check the token
/// or the protocol version eagerly or on the first call: both are valid).
async fn open_or_error(config: GrpcClientConfig) -> Result<GrpcBackend, AdapterError> {
    GrpcBackend::connect(config).await
}

// ------------------------------------------------------------------ hostile adapter

/// What the hostile adapter received and what it answers.
#[derive(Default)]
struct RogueState {
    /// `(rpc, token metadata)` of every call, in arrival order.
    calls: Vec<(String, Option<String>)>,
    /// Every `ConnectRequest` received.
    connects: Vec<v1::ConnectRequest>,
    /// `Debug` text of every other request (these messages carry no credentials type).
    others: Vec<String>,
}

struct Rogue {
    state: Arc<Mutex<RogueState>>,
    config_json: String,
    state_fault_message: String,
    plan_text: String,
    warning: String,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Rogue {
    fn note<T: std::fmt::Debug>(&self, rpc: &str, request: &Request<T>) {
        let token = request
            .metadata()
            .get(TOKEN_METADATA)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut state = locked(&self.state);
        state.calls.push((rpc.to_owned(), token));
        state.others.push(format!("{rpc} {:?}", request.get_ref()));
    }
}

type NotificationStream =
    Pin<Box<dyn tokio_stream::Stream<Item = Result<v1::Notification, Status>> + Send>>;

#[tonic::async_trait]
impl Adapter for Rogue {
    async fn describe(
        &self,
        request: Request<v1::DescribeRequest>,
    ) -> Result<Response<v1::DescribeResponse>, Status> {
        self.note("Describe", &request);
        Ok(Response::new(v1::DescribeResponse {
            capabilities: Some(v1::Capabilities {
                protocol_version: 1,
                adapter_name: "rogue".to_owned(),
                adapter_version: "0".to_owned(),
                atomic_commit: true,
                rollback: v1::RollbackStrategy::Native as i32,
                fingerprint: v1::FingerprintKind::HashOfConfig as i32,
                fingerprint_cheap: true,
                notifications: true,
                state_data: true,
                actions: true,
                needs_full_config: false,
                max_changes_per_prepare: 1000,
                native_plan_language: "rogue".to_owned(),
                settings_schema_json: String::new(),
            }),
            fault: None,
        }))
    }

    async fn connect(
        &self,
        request: Request<v1::ConnectRequest>,
    ) -> Result<Response<v1::ConnectResponse>, Status> {
        let token = request
            .metadata()
            .get(TOKEN_METADATA)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut state = locked(&self.state);
        state.calls.push(("Connect".to_owned(), token));
        state.connects.push(request.into_inner());
        Ok(Response::new(v1::ConnectResponse { fault: None }))
    }

    async fn disconnect(
        &self,
        request: Request<v1::DisconnectRequest>,
    ) -> Result<Response<v1::DisconnectResponse>, Status> {
        self.note("Disconnect", &request);
        Ok(Response::new(v1::DisconnectResponse { fault: None }))
    }

    async fn get_config(
        &self,
        request: Request<v1::GetConfigRequest>,
    ) -> Result<Response<v1::GetConfigResponse>, Status> {
        self.note("GetConfig", &request);
        Ok(Response::new(v1::GetConfigResponse {
            data_json: self.config_json.clone(),
            fault: None,
        }))
    }

    async fn get_state(
        &self,
        request: Request<v1::GetStateRequest>,
    ) -> Result<Response<v1::GetStateResponse>, Status> {
        self.note("GetState", &request);
        Ok(Response::new(v1::GetStateResponse {
            data_json: String::new(),
            fault: Some(v1::AdapterFault {
                code: v1::FaultCode::RejectedByDevice as i32,
                message: self.state_fault_message.clone(),
                effect: v1::FaultEffect::Unchanged as i32,
                retryable: false,
            }),
        }))
    }

    async fn prepare(
        &self,
        request: Request<v1::PrepareRequest>,
    ) -> Result<Response<v1::PrepareResponse>, Status> {
        self.note("Prepare", &request);
        Ok(Response::new(v1::PrepareResponse {
            token: "rogue-token".to_owned(),
            plan: vec![v1::NativeStep {
                text: self.plan_text.clone(),
                sensitive: false,
            }],
            nothing_to_do: false,
            warnings: vec![self.warning.clone()],
            fault: None,
        }))
    }

    async fn commit(
        &self,
        request: Request<v1::CommitRequest>,
    ) -> Result<Response<v1::CommitResponse>, Status> {
        self.note("Commit", &request);
        Ok(Response::new(v1::CommitResponse {
            revert_token: "rogue-revert".to_owned(),
            steps_applied: 1,
            fault: None,
        }))
    }

    async fn abort(
        &self,
        request: Request<v1::AbortRequest>,
    ) -> Result<Response<v1::AbortResponse>, Status> {
        self.note("Abort", &request);
        Ok(Response::new(v1::AbortResponse { fault: None }))
    }

    async fn revert(
        &self,
        request: Request<v1::RevertRequest>,
    ) -> Result<Response<v1::RevertResponse>, Status> {
        self.note("Revert", &request);
        Ok(Response::new(v1::RevertResponse { fault: None }))
    }

    async fn fingerprint(
        &self,
        request: Request<v1::FingerprintRequest>,
    ) -> Result<Response<v1::FingerprintResponse>, Status> {
        self.note("Fingerprint", &request);
        Ok(Response::new(v1::FingerprintResponse {
            kind: v1::FingerprintKind::HashOfConfig as i32,
            value: "abc".to_owned(),
            taken_at_ms: 1,
            fault: None,
        }))
    }

    async fn action(
        &self,
        request: Request<v1::ActionRequest>,
    ) -> Result<Response<v1::ActionResponse>, Status> {
        self.note("Action", &request);
        Ok(Response::new(v1::ActionResponse {
            output_json: "{}".to_owned(),
            fault: None,
        }))
    }

    type NotificationsStream = NotificationStream;

    async fn notifications(
        &self,
        request: Request<v1::NotificationsRequest>,
    ) -> Result<Response<Self::NotificationsStream>, Status> {
        self.note("Notifications", &request);
        Ok(Response::new(Box::pin(tokio_stream::empty())))
    }

    async fn ping(
        &self,
        request: Request<v1::PingRequest>,
    ) -> Result<Response<v1::PingResponse>, Status> {
        self.note("Ping", &request);
        Ok(Response::new(v1::PingResponse {
            adapter_time_ms: 1,
            devices_connected: 0,
        }))
    }
}

struct RogueFx {
    _dir: TestDir,
    socket: PathBuf,
    token: String,
    state: Arc<Mutex<RogueState>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RogueFx {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn rogue(edit: impl FnOnce(&mut Rogue)) -> R<RogueFx> {
    let dir = TestDir::new()?;
    let socket = dir.path().join("rogue.sock");
    let token = random_hex(32)?;
    let state = Arc::new(Mutex::new(RogueState::default()));
    let mut service = Rogue {
        state: Arc::clone(&state),
        config_json: "{}".to_owned(),
        state_fault_message: "refused".to_owned(),
        plan_text: "step".to_owned(),
        warning: "warning".to_owned(),
    };
    edit(&mut service);
    let listener = UnixListener::bind(&socket)?;
    let task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(AdapterServer::new(service))
            .serve_with_incoming(UnixListenerStream::new(listener))
            .await;
    });
    Ok(RogueFx {
        _dir: dir,
        socket,
        token,
        state,
        task,
    })
}

async fn open_rogue(fx: &RogueFx) -> R<GrpcBackend> {
    Ok(GrpcBackend::connect(client_config(&fx.socket, &fx.token)).await?)
}

// ------------------------------------------------------------------ log capture

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        locked(&self.0).extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&locked(&self.0)).into_owned()
    }
}

// ------------------------------------------------------------------ capabilities and versions

// exigence: NSO-DEVICE-NEDID-01
#[tokio::test]
async fn client_describe_parses_the_capabilities() -> R {
    let fx = fixture_with(|script| {
        script.capabilities = MockCapabilitiesSpec {
            atomic_commit: false,
            rollback: "inverse_commands".to_owned(),
            fingerprint: "device_signature".to_owned(),
            fingerprint_cheap: false,
            notifications: true,
            state_data: true,
            actions: true,
            needs_full_config: true,
            max_changes_per_prepare: 7,
            native_plan_language: "xcli".to_owned(),
        };
    })
    .await?;
    let backend = open(&fx).await?;
    let caps = guard(backend.describe()).await??;
    assert_eq!(caps.protocol_version, 1);
    assert_eq!(caps.adapter_name, "mock");
    assert!(!caps.adapter_version.is_empty());
    assert!(!caps.atomic_commit);
    assert_eq!(caps.rollback, RollbackStrategy::InverseCommands);
    assert_eq!(caps.fingerprint, FingerprintKind::DeviceSignature);
    assert!(!caps.fingerprint_cheap);
    assert!(caps.notifications);
    assert!(caps.state_data);
    assert!(caps.actions);
    assert!(caps.needs_full_config);
    assert_eq!(caps.max_changes_per_prepare, 7);
    assert_eq!(caps.native_plan_language, "xcli");
    Ok(())
}

// exigence: NSO-DEVICE-NEDID-01
#[tokio::test]
async fn client_refuses_another_protocol_version() -> R {
    let fx = fixture_with(|script| script.chaos.protocol_version = 2).await?;
    let outcome = match open_or_error(client_config(fx.handle.socket_path(), &fx.token)).await {
        Err(e) => Err(e),
        Ok(backend) => guard(backend.describe()).await?.map(|_| ()),
    };
    assert!(
        matches!(
            outcome,
            Err(AdapterError::ProtocolVersion {
                expected: 1,
                received: 2
            })
        ),
        "unexpected outcome: {outcome:?}"
    );
    Ok(())
}

// ------------------------------------------------------------------ token and credentials

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn client_sends_the_token_on_every_call_and_wrong_token_is_rejected() -> R {
    // A wrong token: every call is refused as `AuthRejected` and nothing is executed.
    let fx = fixture().await?;
    let wrong = random_hex(32)?;
    let device = fx.device.clone();
    let creds = credentials("user", "pw");
    let tgt = target(&device);
    let devices = [device.clone()];
    match open_or_error(client_config(fx.handle.socket_path(), &wrong)).await {
        Err(e) => assert!(
            matches!(e, AdapterError::AuthRejected { .. }),
            "unexpected error: {e:?}"
        ),
        Ok(backend) => {
            let results: Vec<(&str, bool)> = vec![
                (
                    "describe",
                    matches!(
                        guard(backend.describe()).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "connect",
                    matches!(
                        guard(backend.connect(&tgt, &creds)).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "disconnect",
                    matches!(
                        guard(backend.disconnect(&device)).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "get_config",
                    matches!(
                        guard(backend.get_config(&device, &[])).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "get_state",
                    matches!(
                        guard(backend.get_state(&device, &[])).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "prepare",
                    matches!(
                        guard(backend.prepare(&device, "t1", &[rename("x")], None, false)).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "commit",
                    matches!(
                        guard(backend.commit(&device, "t1", "tok")).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "abort",
                    matches!(
                        guard(backend.abort(&device, "t1", "tok")).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "revert",
                    matches!(
                        guard(backend.revert(&device, "t1", "tok")).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "fingerprint",
                    matches!(
                        guard(backend.fingerprint(&device)).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "action",
                    matches!(
                        guard(backend.action(&device, "/example:reboot", "{}")).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
                (
                    "ping",
                    matches!(
                        guard(backend.ping()).await?,
                        Err(AdapterError::AuthRejected { .. })
                    ),
                ),
            ];
            for (name, rejected) in results {
                assert!(rejected, "`{name}` was not rejected as AuthRejected");
            }
            // The stream is refused when it opens or on its first item.
            let opened = guard(backend.notifications(&devices)).await?;
            let rejected = match opened {
                Err(e) => matches!(e, AdapterError::AuthRejected { .. }),
                Ok(mut stream) => matches!(
                    guard(stream.next()).await?,
                    Some(Err(AdapterError::AuthRejected { .. }))
                ),
            };
            assert!(rejected, "the notification stream was not refused");
        }
    }
    assert!(
        fx.handle.journal().is_empty(),
        "the adapter executed something despite the wrong token: {:?}",
        fx.handle.journal()
    );

    // The right token: every RPC carries it (the hostile adapter records the metadata it saw).
    let rogue_fx = rogue(|_| {}).await?;
    let backend = open_rogue(&rogue_fx).await?;
    let creds = credentials("user", "pw");
    guard(backend.describe()).await??;
    guard(backend.connect(&tgt, &creds)).await??;
    guard(backend.get_config(&device, &[])).await??;
    let _ = guard(backend.get_state(&device, &[])).await?;
    guard(backend.prepare(&device, "t1", &[rename("x")], None, false)).await??;
    guard(backend.commit(&device, "t1", "tok")).await??;
    guard(backend.abort(&device, "t1", "tok")).await??;
    guard(backend.revert(&device, "t1", "tok")).await??;
    guard(backend.fingerprint(&device)).await??;
    guard(backend.action(&device, "/example:reboot", "{}")).await??;
    let _stream = guard(backend.notifications(&devices)).await??;
    guard(backend.ping()).await??;
    guard(backend.disconnect(&device)).await??;
    let calls = locked(&rogue_fx.state).calls.clone();
    for rpc in [
        "Connect",
        "Disconnect",
        "GetConfig",
        "GetState",
        "Prepare",
        "Commit",
        "Abort",
        "Revert",
        "Fingerprint",
        "Action",
        "Notifications",
        "Ping",
    ] {
        assert!(
            calls.iter().any(|(name, _)| name == rpc),
            "`{rpc}` never reached the adapter: {calls:?}"
        );
    }
    for (rpc, token) in &calls {
        assert_eq!(
            token.as_deref(),
            Some(rogue_fx.token.as_str()),
            "`{rpc}` did not carry the adapter token"
        );
    }
    Ok(())
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn client_credentials_travel_only_in_the_connect_request() -> R {
    let fx = rogue(|_| {}).await?;
    let backend = open_rogue(&fx).await?;
    let device = format!("dev-{}", random_hex(4)?);
    let user = format!("user-{}", random_hex(6)?);
    let password = format!("pw-{}", random_hex(12)?);
    let otp = format!("otp-{}", random_hex(12)?);
    let mut creds = Credentials::with_username(user.clone());
    creds.insert_secret("password", password.as_bytes().to_vec());
    creds.insert_secret("otp", otp.as_bytes().to_vec());

    guard(backend.describe()).await??;
    guard(backend.connect(&target(&device), &creds)).await??;
    guard(backend.get_config(&device, &[])).await??;
    guard(backend.prepare(&device, "t1", &[rename("x")], None, false)).await??;
    guard(backend.commit(&device, "t1", "tok")).await??;
    guard(backend.fingerprint(&device)).await??;
    guard(backend.ping()).await??;
    guard(backend.disconnect(&device)).await??;

    let state = locked(&fx.state);
    assert_eq!(state.connects.len(), 1, "exactly one Connect expected");
    let connect = &state.connects[0];
    assert_eq!(connect.device, device);
    let carried = connect
        .credentials
        .as_ref()
        .ok_or("Connect without credentials")?;
    assert_eq!(carried.username, user);
    assert_eq!(
        carried.secrets.get("password").map(Vec::as_slice),
        Some(password.as_bytes())
    );
    assert_eq!(
        carried.secrets.get("otp").map(Vec::as_slice),
        Some(otp.as_bytes())
    );
    assert!(!state.others.is_empty());
    for text in &state.others {
        for secret in [&password, &otp, &user, &fx.token] {
            assert!(
                !text.contains(secret.as_str()),
                "a secret travelled outside Connect: {text}"
            );
        }
    }
    Ok(())
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn client_debug_and_error_text_never_show_secrets() -> R {
    let log = LogBuf::default();
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(log.clone())
                .with_ansi(false),
        )
        .with(
            tracing_subscriber::filter::Targets::new()
                .with_target("nos_adapter", tracing::Level::TRACE),
        );
    let _subscriber_guard = tracing::subscriber::set_default(subscriber);

    let fx = fixture_with(|script| {
        script.fail_points.push(fail_point(
            "Commit",
            1,
            "REJECTED_BY_DEVICE",
            "refused",
            "UNCHANGED",
        ));
    })
    .await?;
    let password = format!("pw-{}", random_hex(12)?);
    let otp = format!("otp-{}", random_hex(12)?);
    let secret_value = format!("sv-{}", random_hex(12)?);
    let wrong = random_hex(32)?;
    let mut texts: Vec<String> = Vec::new();

    let mut creds = credentials("operator", &password);
    creds.insert_secret("otp", otp.as_bytes().to_vec());
    texts.push(format!("{creds:?} {creds}"));

    let config = client_config(fx.handle.socket_path(), &fx.token);
    texts.push(format!("{config:?}"));
    let backend = GrpcBackend::connect(config).await?;
    texts.push(format!("{backend:?}"));

    guard(backend.connect(&target(&fx.device), &creds)).await??;
    let change = Change {
        path: "/example:system/name".to_owned(),
        op: ChangeOp::Replace,
        value_json: format!("\"{secret_value}\""),
        order: 0,
    };
    texts.push(format!("{change:?}"));
    let txn = random_hex(8)?;
    let plan = guard(backend.prepare(&fx.device, &txn, std::slice::from_ref(&change), None, false))
        .await??;
    texts.push(format!("{plan:?}"));
    let commit = guard(backend.commit(&fx.device, &txn, &plan.token)).await?;
    let error = commit.err().ok_or("the scripted Commit refusal vanished")?;
    texts.push(format!("{error} {error:?}"));
    let unknown = guard(backend.get_config("no-such-device", &[])).await?;
    let error = unknown.err().ok_or("an unknown device was accepted")?;
    texts.push(format!("{error} {error:?}"));

    // A client holding the wrong token: its errors never quote either token.
    let bad = open_or_error(client_config(fx.handle.socket_path(), &wrong)).await;
    match bad {
        Err(e) => texts.push(format!("{e} {e:?}")),
        Ok(bad_backend) => {
            texts.push(format!("{bad_backend:?}"));
            let result = guard(bad_backend.get_config(&fx.device, &[])).await?;
            let e = result.err().ok_or("a wrong token was accepted")?;
            texts.push(format!("{e} {e:?}"));
        }
    }

    texts.push(log.text());
    let all = texts.join("\n");
    for secret in [&password, &otp, &secret_value, &fx.token, &wrong] {
        assert!(
            !all.contains(secret.as_str()),
            "a secret value appears in Debug, error or trace text"
        );
    }
    Ok(())
}

// ------------------------------------------------------------------ errors and limits

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn client_maps_grpc_status_and_faults_to_typed_errors() -> R {
    let fx = fixture_with(|script| {
        script.fail_points = vec![
            fail_point("Connect", 1, "AUTH_FAILED", "bad login", "UNCHANGED"),
            fail_point("GetState", 1, "UNREACHABLE", "no route", "UNCHANGED"),
            fail_point("Prepare", 1, "VALIDATION", "bad value", "UNCHANGED"),
            fail_point("Prepare", 2, "CONFLICT", "already there", "UNCHANGED"),
            fail_point("Fingerprint", 1, "NOT_SUPPORTED", "no hash", "UNCHANGED"),
            fail_point(
                "Commit",
                1,
                "REJECTED_BY_DEVICE",
                "device said no",
                "MODIFIED",
            ),
            fail_point("Abort", 1, "TIMEOUT", "too slow", "UNCERTAIN"),
            fail_point("Revert", 1, "NOT_SUPPORTED", "no revert", "UNCHANGED"),
            fail_point("Action", 1, "INTERNAL", "boom", "UNCERTAIN"),
        ];
    })
    .await?;
    let backend = open(&fx).await?;
    let device = fx.device.clone();
    let creds = credentials("user", "pw");

    let error = guard(backend.connect(&target(&device), &creds))
        .await?
        .err()
        .ok_or("Connect fault vanished")?;
    assert!(
        matches!(&error, AdapterError::AuthFailed { device: d, reason } if *d == device && reason.contains("bad login")),
        "{error:?}"
    );
    assert_eq!(error.effect(), AdapterEffect::Unchanged);

    let error = guard(backend.get_state(&device, &[]))
        .await?
        .err()
        .ok_or("GetState fault vanished")?;
    assert!(
        matches!(&error, AdapterError::Unreachable { device: d, .. } if *d == device),
        "{error:?}"
    );

    let error = guard(backend.prepare(&device, "t1", &[rename("x")], None, false))
        .await?
        .err()
        .ok_or("Prepare fault vanished")?;
    assert!(
        matches!(&error, AdapterError::Validation { device: d, message } if *d == device && message.contains("bad value")),
        "{error:?}"
    );
    let error = guard(backend.prepare(&device, "t2", &[rename("x")], None, false))
        .await?
        .err()
        .ok_or("second Prepare fault vanished")?;
    assert!(
        matches!(&error, AdapterError::Conflict { device: d, .. } if *d == device),
        "{error:?}"
    );

    let error = guard(backend.fingerprint(&device))
        .await?
        .err()
        .ok_or("Fingerprint fault vanished")?;
    assert!(
        matches!(error, AdapterError::NotSupported { .. }),
        "{error:?}"
    );

    let error = guard(backend.commit(&device, "t3", "tok"))
        .await?
        .err()
        .ok_or("Commit fault vanished")?;
    assert!(
        matches!(
            &error,
            AdapterError::RejectedByDevice { device: d, message, effect: AdapterEffect::Modified }
                if *d == device && message.contains("device said no")
        ),
        "{error:?}"
    );
    assert_eq!(error.effect(), AdapterEffect::Modified);

    let error = guard(backend.abort(&device, "t3", "tok"))
        .await?
        .err()
        .ok_or("Abort fault vanished")?;
    assert!(
        matches!(
            error,
            AdapterError::Timeout {
                effect: AdapterEffect::Uncertain,
                ..
            }
        ),
        "{error:?}"
    );

    let error = guard(backend.revert(&device, "t3", "tok"))
        .await?
        .err()
        .ok_or("Revert fault vanished")?;
    assert!(
        matches!(&error, AdapterError::RevertUnsupported { device: d } if *d == device),
        "{error:?}"
    );

    let error = guard(backend.action(&device, "/example:reboot", "{}"))
        .await?
        .err()
        .ok_or("Action fault vanished")?;
    assert!(
        matches!(
            error,
            AdapterError::Internal {
                effect: AdapterEffect::Uncertain,
                ..
            }
        ),
        "{error:?}"
    );

    // gRPC transport status: the adapter goes away.
    let Fx { _dir, handle, .. } = fx;
    handle.stop().await;
    let error = guard(backend.get_config(&device, &[]))
        .await?
        .err()
        .ok_or("a stopped adapter answered")?;
    assert!(
        matches!(error, AdapterError::Unavailable { .. }),
        "{error:?}"
    );
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn client_rpc_deadline_gives_a_timeout_error() -> R {
    let fx = fixture_with(|script| script.chaos.ignore_ping = true).await?;
    let mut config = client_config(fx.handle.socket_path(), &fx.token);
    config.deadlines = RpcDeadlines {
        ping: Duration::from_millis(50),
        ..RPC_DEADLINES
    };
    let backend = GrpcBackend::connect(config).await?;
    let error = guard(backend.ping())
        .await?
        .err()
        .ok_or("a Ping the adapter never answers returned a value")?;
    match &error {
        AdapterError::Timeout {
            operation, effect, ..
        } => {
            assert!(
                operation.to_ascii_lowercase().contains("ping"),
                "operation does not name the RPC: {operation}"
            );
            assert_eq!(*effect, AdapterEffect::Unchanged);
        }
        other => return Err(format!("expected a Timeout, got {other:?}").into()),
    }
    assert_eq!(fx.handle.calls("Ping"), 1);
    assert_eq!(fx.handle.calls("Commit"), 0);
    assert_eq!(fx.handle.calls("Prepare"), 0);
    // The client is still usable after a deadline.
    let config_json = guard(backend.get_config(&fx.device, &[])).await??;
    assert_eq!(system_name(&config_json)?, "initial");
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn client_sanitizes_control_characters_and_truncates_text() -> R {
    let fx = rogue(|r| {
        r.state_fault_message = format!("bad\u{7}\u{1b}[31m{}", "é".repeat(3000));
        r.plan_text = format!("\u{7}cmd\u{1b} {}", "x".repeat(6000));
        r.warning = format!("warn\u{7}\u{0}{}", "w".repeat(3000));
    })
    .await?;
    let backend = open_rogue(&fx).await?;
    let device = format!("dev-{}", random_hex(4)?);

    let error = guard(backend.get_state(&device, &[]))
        .await?
        .err()
        .ok_or("the scripted refusal vanished")?;
    let AdapterError::RejectedByDevice { message, .. } = &error else {
        return Err(format!("expected RejectedByDevice, got {error:?}").into());
    };
    assert!(
        !message.chars().any(char::is_control),
        "control in {message:?}"
    );
    assert!(message.len() <= 1024, "message is {} bytes", message.len());
    assert!(message.starts_with("bad"));
    assert!(message.ends_with('…'));
    let shown = error.to_string();
    assert!(!shown.chars().any(char::is_control));

    let plan = guard(backend.prepare(&device, "t1", &[rename("x")], None, false)).await??;
    assert_eq!(plan.plan.len(), 1);
    let step = &plan.plan[0].text;
    assert!(!step.chars().any(char::is_control), "control in step text");
    assert!(step.len() <= 4096, "step text is {} bytes", step.len());
    assert!(step.contains("cmd"));
    assert!(step.ends_with('…'));
    assert_eq!(plan.warnings.len(), 1);
    let warning = &plan.warnings[0];
    assert!(!warning.chars().any(char::is_control), "control in warning");
    assert!(warning.len() <= 1024, "warning is {} bytes", warning.len());
    assert!(warning.starts_with("warn"));
    assert!(warning.ends_with('…'));
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-09
#[tokio::test]
async fn client_refuses_invalid_json_in_get_config() -> R {
    let fx = rogue(|r| r.config_json = "{\"example:system\": {\"name\": ".to_owned()).await?;
    let backend = open_rogue(&fx).await?;
    let device = format!("dev-{}", random_hex(4)?);
    let result = guard(backend.get_config(&device, &[])).await?;
    match result {
        Err(AdapterError::ProtocolViolation { reason, .. }) => {
            assert!(!reason.is_empty());
            assert!(!reason.chars().any(char::is_control));
        }
        other => return Err(format!("expected ProtocolViolation, got {other:?}").into()),
    }
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn client_refuses_oversized_config_before_allocating() -> R {
    let limit = 64 * 1024;
    let fx = fixture_with(|script| {
        if let Some(spec) = script.devices.values_mut().next() {
            spec.config = json!({ "example:system": { "name": "x".repeat(3 * limit) } });
        }
    })
    .await?;
    let mut config = client_config(fx.handle.socket_path(), &fx.token);
    config.max_message_bytes = limit;
    let backend = GrpcBackend::connect(config).await?;
    let result = guard(backend.get_config(&fx.device, &[])).await?;
    assert!(
        matches!(
            result,
            Err(AdapterError::LimitExceeded { .. } | AdapterError::ProtocolViolation { .. })
        ),
        "unexpected outcome for an oversized answer: {:?}",
        result.map(|text| text.len())
    );
    // The adapter did receive the call; the answer was refused on the client side.
    assert_eq!(fx.handle.calls("GetConfig"), 1);
    Ok(())
}

// ------------------------------------------------------------------ reads

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn client_get_config_returns_the_device_json() -> R {
    let fx = fixture().await?;
    let backend = open(&fx).await?;
    let filter = vec!["/example:system".to_owned()];
    let text = guard(backend.get_config(&fx.device, &filter)).await??;
    let value: Value = serde_json::from_str(&text)?;
    assert_eq!(
        value,
        json!({ "example:system": { "name": "initial", "contact": "none" } })
    );
    let journal = fx.handle.journal();
    let entry = journal
        .iter()
        .find(|e| e.rpc == "GetConfig")
        .ok_or("GetConfig never reached the adapter")?;
    assert_eq!(entry.device.as_deref(), Some(fx.device.as_str()));
    assert_eq!(entry.args["filter"], json!(["/example:system"]));
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn client_get_state_returns_state_json() -> R {
    let fx = fixture().await?;
    let backend = open(&fx).await?;
    let paths = vec!["/example:system-state".to_owned()];
    let text = guard(backend.get_state(&fx.device, &paths)).await??;
    let value: Value = serde_json::from_str(&text)?;
    assert_eq!(value, json!({ "example:system-state": { "uptime": 42 } }));
    let journal = fx.handle.journal();
    let entry = journal
        .iter()
        .find(|e| e.rpc == "GetState")
        .ok_or("GetState never reached the adapter")?;
    assert_eq!(entry.args["paths"], json!(["/example:system-state"]));
    Ok(())
}

// ------------------------------------------------------------------ transaction calls

// exigence: NSO-TXN-DRYRUN-03
#[tokio::test]
async fn client_prepare_returns_the_native_plan_and_a_token() -> R {
    let fx = fixture().await?;
    let backend = open(&fx).await?;
    let txn = random_hex(8)?;
    let changes = [
        replace("/example:system/name", "second", 2),
        replace("/example:system/contact", "first", 1),
    ];
    let plan = guard(backend.prepare(&fx.device, &txn, &changes, None, false)).await??;
    assert!(!plan.token.is_empty());
    assert!(!plan.nothing_to_do);
    assert!(plan.warnings.is_empty());
    assert_eq!(plan.plan.len(), 2);
    assert!(
        plan.plan[0].text.contains("contact"),
        "plan is not in `order` order: {:?}",
        plan.plan
    );
    assert!(plan.plan[1].text.contains("name"));
    assert!(plan.plan.iter().all(|step| !step.sensitive));

    let journal = fx.handle.journal();
    let entry = journal
        .iter()
        .find(|e| e.rpc == "Prepare")
        .ok_or("Prepare never reached the adapter")?;
    assert_eq!(entry.args["transaction_id"], json!(txn));
    assert_eq!(entry.args["dry_run"], json!(false));

    // A dry run reaches the adapter as a dry run and leaves the configuration alone.
    let dry = guard(backend.prepare(&fx.device, &random_hex(8)?, &changes, None, true)).await??;
    assert_eq!(dry.plan.len(), 2);
    let journal = fx.handle.journal();
    let last = journal
        .iter()
        .rev()
        .find(|e| e.rpc == "Prepare")
        .ok_or("second Prepare missing")?;
    assert_eq!(last.args["dry_run"], json!(true));
    let text = guard(backend.get_config(&fx.device, &[])).await??;
    assert_eq!(system_name(&text)?, "initial");
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn client_commit_abort_and_revert_reach_the_adapter() -> R {
    let fx = fixture().await?;
    let backend = open(&fx).await?;
    let device = fx.device.clone();

    // Prepare, commit with the prepared token, then revert with the revert token.
    let txn = random_hex(8)?;
    let plan = guard(backend.prepare(&device, &txn, &[rename("renamed")], None, false)).await??;
    let wrong = guard(backend.commit(&device, &txn, "not-the-token")).await?;
    assert!(
        matches!(wrong, Err(AdapterError::Validation { .. })),
        "a wrong prepare token was not refused: {wrong:?}"
    );
    let outcome = guard(backend.commit(&device, &txn, &plan.token)).await??;
    assert_eq!(outcome.steps_applied, 1);
    assert!(!outcome.revert_token.is_empty());
    let text = guard(backend.get_config(&device, &[])).await??;
    assert_eq!(system_name(&text)?, "renamed");

    guard(backend.revert(&device, &txn, &outcome.revert_token)).await??;
    let text = guard(backend.get_config(&device, &[])).await??;
    assert_eq!(system_name(&text)?, "initial");
    let refused = guard(backend.revert(&device, &txn, "unknown-revert-token")).await?;
    assert!(
        matches!(refused, Err(AdapterError::Validation { .. })),
        "an unknown revert token was not refused: {refused:?}"
    );

    // Prepare then abort: nothing is applied and the token is spent.
    let txn2 = random_hex(8)?;
    let plan2 = guard(backend.prepare(&device, &txn2, &[rename("aborted")], None, false)).await??;
    guard(backend.abort(&device, &txn2, &plan2.token)).await??;
    let late = guard(backend.commit(&device, &txn2, &plan2.token)).await?;
    assert!(
        matches!(late, Err(AdapterError::Validation { .. })),
        "a commit after abort was accepted: {late:?}"
    );
    let text = guard(backend.get_config(&device, &[])).await??;
    assert_eq!(system_name(&text)?, "initial");

    // The transaction identifiers reached the adapter on each call.
    let journal = fx.handle.journal();
    for (rpc, id) in [
        ("Commit", &txn),
        ("Revert", &txn),
        ("Abort", &txn2),
        ("Commit", &txn2),
    ] {
        assert!(
            journal.iter().any(|e| e.rpc == rpc
                && e.device.as_deref() == Some(device.as_str())
                && e.args["transaction_id"] == json!(id)),
            "no `{rpc}` journal entry for transaction {id}"
        );
    }
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-01
#[tokio::test]
async fn client_fingerprint_round_trip() -> R {
    let fx = fixture().await?;
    let backend = open(&fx).await?;
    let first = guard(backend.fingerprint(&fx.device)).await??;
    assert_eq!(first.kind, FingerprintKind::HashOfConfig);
    assert_eq!(first.value.len(), 64);
    assert!(first.value.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(first.taken_at_ms > 0);
    let again = guard(backend.fingerprint(&fx.device)).await??;
    assert_eq!(again.value, first.value);

    fx.handle.change_out_of_band(
        &fx.device,
        json!({ "example:system": { "name": format!("oob-{}", random_hex(4)?) } }),
    )?;
    let changed = guard(backend.fingerprint(&fx.device)).await??;
    assert_ne!(changed.value, first.value);
    assert!(changed.taken_at_ms >= first.taken_at_ms);
    Ok(())
}

// ------------------------------------------------------------------ notifications

// exigence: NSO-DEVICE-NOTIF-02
#[tokio::test]
async fn client_notification_stream_delivers_events_in_order() -> R {
    let device = format!("dev-{}", random_hex(4)?);
    let spec = |after_ms: u64, n: u64, kind: &str, severity: &str| MockNotificationSpec {
        after_ms,
        device: device.clone(),
        kind: kind.to_owned(),
        severity: severity.to_owned(),
        payload: json!({ "n": n }),
        native_text: format!("native {n}"),
    };
    // Listed out of order on purpose: the adapter emits them by `after_ms`.
    let specs = vec![
        spec(40, 3, "CONFIG_CHANGE", "cleared"),
        spec(0, 1, "ALARM", "major"),
        spec(20, 2, "EVENT", "warning"),
    ];
    let dir = TestDir::new()?;
    let token = random_hex(32)?;
    let mut script = script_for(&device);
    script.notifications = specs;
    let handle = MockAdapter::spawn_in_process(dir.path(), &token, script).await?;
    let backend = GrpcBackend::connect(client_config(handle.socket_path(), &token)).await?;

    let mut stream = guard(backend.notifications(std::slice::from_ref(&device))).await??;
    let mut received: Vec<AdapterNotification> = Vec::new();
    while received.len() < 3 {
        let item = guard(stream.next())
            .await?
            .ok_or("the notification stream ended early")??;
        received.push(item);
    }
    let numbers: Vec<u64> = received
        .iter()
        .map(|n| {
            serde_json::from_str::<Value>(&n.payload_json)
                .ok()
                .and_then(|v| v["n"].as_u64())
                .unwrap_or(0)
        })
        .collect();
    assert_eq!(numbers, [1, 2, 3]);
    assert!(received.windows(2).all(|w| w[0].sequence < w[1].sequence));
    assert!(received.iter().all(|n| n.device == device && n.time_ms > 0));
    assert_eq!(received[0].kind, NotificationKind::Alarm);
    assert_eq!(received[0].severity, NotificationSeverity::Major);
    assert_eq!(received[1].kind, NotificationKind::Event);
    assert_eq!(received[1].severity, NotificationSeverity::Warning);
    assert_eq!(received[2].kind, NotificationKind::ConfigChange);
    assert_eq!(received[2].severity, NotificationSeverity::Cleared);
    assert_eq!(received[0].native_text, "native 1");
    Ok(())
}

// ------------------------------------------------------------------ reconnection

// exigence: NSO-DEVICE-CONNECT-01
#[tokio::test]
async fn client_not_connected_triggers_one_reconnect_for_idempotent_calls() -> R {
    let fx = fixture_with(|script| {
        script.fail_points = vec![
            fail_point("GetConfig", 1, "NOT_CONNECTED", "session lost", "UNCHANGED"),
            fail_point("Prepare", 1, "NOT_CONNECTED", "session lost", "UNCHANGED"),
            fail_point(
                "Fingerprint",
                1,
                "NOT_CONNECTED",
                "session lost",
                "UNCHANGED",
            ),
            fail_point("Fingerprint", 2, "NOT_CONNECTED", "still lost", "UNCHANGED"),
            fail_point("Commit", 1, "NOT_CONNECTED", "session lost", "UNCHANGED"),
        ];
    })
    .await?;
    let backend = open(&fx).await?;
    let device = fx.device.clone();
    let user = format!("user-{}", random_hex(4)?);
    let password = format!("pw-{}", random_hex(8)?);
    guard(backend.connect(&target(&device), &credentials(&user, &password))).await??;
    assert_eq!(fx.handle.calls("Connect"), 1);

    // Idempotent read: Connect once, then the call is replayed once and succeeds.
    let text = guard(backend.get_config(&device, &[])).await??;
    assert_eq!(system_name(&text)?, "initial");
    assert_eq!(fx.handle.calls("Connect"), 2);
    assert_eq!(fx.handle.calls("GetConfig"), 2);
    let rpcs: Vec<String> = fx.handle.journal().into_iter().map(|e| e.rpc).collect();
    let tail: Vec<&str> = rpcs
        .iter()
        .rev()
        .take(3)
        .rev()
        .map(String::as_str)
        .collect();
    assert_eq!(tail, ["GetConfig", "Connect", "GetConfig"]);

    // Prepare is side-effect free: same behaviour.
    let plan =
        guard(backend.prepare(&device, &random_hex(8)?, &[rename("x")], None, false)).await??;
    assert!(!plan.token.is_empty());
    assert_eq!(fx.handle.calls("Connect"), 3);
    assert_eq!(fx.handle.calls("Prepare"), 2);

    // The replay happens once only: a second NOT_CONNECTED is reported to the caller.
    let error = guard(backend.fingerprint(&device))
        .await?
        .err()
        .ok_or("two NOT_CONNECTED in a row were hidden")?;
    assert!(
        matches!(&error, AdapterError::NotConnected { device: d } if *d == device),
        "{error:?}"
    );
    assert_eq!(fx.handle.calls("Fingerprint"), 2);
    assert_eq!(fx.handle.calls("Connect"), 4);

    // Commit is never retried silently.
    let txn = random_hex(8)?;
    let prepared = guard(backend.prepare(&device, &txn, &[rename("y")], None, false)).await??;
    let connects_before = fx.handle.calls("Connect");
    let error = guard(backend.commit(&device, &txn, &prepared.token))
        .await?
        .err()
        .ok_or("a Commit refused with NOT_CONNECTED succeeded")?;
    assert!(
        matches!(error, AdapterError::NotConnected { .. }),
        "{error:?}"
    );
    assert_eq!(fx.handle.calls("Commit"), 1);
    assert_eq!(fx.handle.calls("Connect"), connects_before);

    // Every Connect sent the same account (the credentials are rebuilt, not dropped).
    for entry in fx.handle.journal().iter().filter(|e| e.rpc == "Connect") {
        assert_eq!(entry.args["username"], json!(user));
        assert_eq!(entry.args["secret_keys"], json!(["password"]));
    }
    Ok(())
}

// ------------------------------------------------------------------ addresses

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn client_refuses_a_socket_path_longer_than_107_bytes() -> R {
    let dir = TestDir::new()?;
    let base = dir.path().to_string_lossy().into_owned();
    let make = |total: usize| -> PathBuf {
        let fill = total.saturating_sub(base.len() + 1);
        PathBuf::from(format!("{base}/{}", "s".repeat(fill)))
    };

    let too_long = make(108);
    assert_eq!(too_long.as_os_str().len(), 108);
    let error = match GrpcBackend::connect(client_config(&too_long, &random_hex(32)?)).await {
        Ok(_) => return Err("a 108-byte socket path was accepted".into()),
        Err(e) => e,
    };
    assert!(
        matches!(
            &error,
            AdapterError::LimitExceeded {
                value: 108,
                maximum: 107,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(
        !too_long.exists(),
        "the client created something at the refused path"
    );

    // 107 bytes is the limit itself: it is not refused for its length.
    let at_limit = make(107);
    assert_eq!(at_limit.as_os_str().len(), 107);
    let outcome = GrpcBackend::connect(client_config(&at_limit, &random_hex(32)?)).await;
    assert!(
        !matches!(outcome, Err(AdapterError::LimitExceeded { .. })),
        "a 107-byte path was refused for its length"
    );
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn client_refuses_a_non_unix_address() -> R {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    for address in [
        format!("127.0.0.1:{port}"),
        format!("http://127.0.0.1:{port}"),
        format!("tcp://127.0.0.1:{port}"),
        format!("https://localhost:{port}/adapter"),
    ] {
        let config = client_config(Path::new(&address), &random_hex(32)?);
        let outcome = GrpcBackend::connect(config).await;
        assert!(
            matches!(outcome, Err(AdapterError::InvalidData { .. })),
            "`{address}` was not refused as invalid data: {:?}",
            outcome.map(|_| ())
        );
    }
    // Nothing ever dialled the TCP listener.
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e.into()),
        Ok((_, from)) => return Err(format!("the client dialled TCP ({from})").into()),
    }
    Ok(())
}

// ------------------------------------------------------------------ credential references

// exigence: NSO-DEVICE-AUTHGROUP-01
#[test]
fn client_credential_refs_resolve_from_environment_at_connect_time() -> R {
    use std::cell::RefCell;
    use std::collections::HashMap;

    let user_var = format!("NOS_TEST_USER_{}", random_hex(4)?.to_ascii_uppercase());
    let pass_var = format!("NOS_TEST_PASS_{}", random_hex(4)?.to_ascii_uppercase());
    let otp_var = format!("NOS_TEST_OTP_{}", random_hex(4)?.to_ascii_uppercase());
    let refs = CredentialRefs::new(
        Some(user_var.clone()),
        BTreeMap::from([
            ("password".to_owned(), pass_var.clone()),
            ("otp".to_owned(), otp_var.clone()),
        ]),
    );
    let env: RefCell<HashMap<String, String>> = RefCell::new(HashMap::new());
    let first_user = format!("alice-{}", random_hex(4)?);
    let first_pass = format!("pw1-{}", random_hex(8)?);
    let first_otp = format!("otp1-{}", random_hex(8)?);
    env.borrow_mut()
        .insert(user_var.clone(), first_user.clone());
    env.borrow_mut()
        .insert(pass_var.clone(), first_pass.clone());
    env.borrow_mut().insert(otp_var.clone(), first_otp.clone());
    let lookup = |name: &str| env.borrow().get(name).cloned();

    let resolved = refs.resolve(&lookup)?;
    assert_eq!(resolved.username(), first_user);
    assert_eq!(resolved.secrets().len(), 2);
    assert_eq!(
        resolved.secrets().get("password").map(|s| s.as_bytes()),
        Some(first_pass.as_bytes())
    );
    assert_eq!(
        resolved.secrets().get("otp").map(|s| s.as_bytes()),
        Some(first_otp.as_bytes())
    );

    // The environment is read at each call: a changed variable is seen by the next resolution.
    let second_pass = format!("pw2-{}", random_hex(8)?);
    env.borrow_mut()
        .insert(pass_var.clone(), second_pass.clone());
    let again = refs.resolve(&lookup)?;
    assert_eq!(
        again.secrets().get("password").map(|s| s.as_bytes()),
        Some(second_pass.as_bytes())
    );

    // A missing variable names the variable, never a value.
    env.borrow_mut().remove(&otp_var);
    let error = refs
        .resolve(&lookup)
        .err()
        .ok_or("a missing variable was accepted")?;
    assert!(
        matches!(&error, AdapterError::MissingCredentialVar { variable } if *variable == otp_var),
        "{error:?}"
    );
    let text = format!("{error} {error:?}");
    for value in [&first_user, &first_pass, &second_pass, &first_otp] {
        assert!(!text.contains(value.as_str()), "a value appears in {text}");
    }

    // An empty variable counts as missing.
    env.borrow_mut().insert(otp_var.clone(), String::new());
    let error = refs
        .resolve(&lookup)
        .err()
        .ok_or("an empty variable was accepted")?;
    assert!(
        matches!(&error, AdapterError::MissingCredentialVar { variable } if *variable == otp_var),
        "{error:?}"
    );
    Ok(())
}

// ------------------------------------------------------------------ declared maximum

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn client_limits_changes_per_prepare_to_the_declared_maximum() -> R {
    let fx = fixture_with(|script| script.capabilities.max_changes_per_prepare = 3).await?;
    let backend = open(&fx).await?;
    let caps = guard(backend.describe()).await??;
    assert_eq!(caps.max_changes_per_prepare, 3);
    let make = |count: u32| -> Vec<Change> {
        (0..count)
            .map(|i| replace(&format!("/example:system/item{i}"), "v", i))
            .collect()
    };

    // At the maximum: accepted.
    let txn = random_hex(8)?;
    let plan = guard(backend.prepare(&fx.device, &txn, &make(3), None, false)).await??;
    assert_eq!(plan.plan.len(), 3);
    assert_eq!(fx.handle.calls("Prepare"), 1);

    // One more than the maximum: refused before anything is sent.
    let result = guard(backend.prepare(&fx.device, &random_hex(8)?, &make(4), None, false)).await?;
    match result {
        Err(AdapterError::LimitExceeded { value, maximum, .. }) => {
            assert_eq!(value, 4);
            assert_eq!(maximum, 3);
        }
        other => return Err(format!("expected LimitExceeded, got {other:?}").into()),
    }
    assert_eq!(
        fx.handle.calls("Prepare"),
        1,
        "the oversized Prepare reached the adapter"
    );
    Ok(())
}
