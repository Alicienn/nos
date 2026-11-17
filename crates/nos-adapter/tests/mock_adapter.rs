//! Locked tests of WP1103T: the scripted test adapter (`nos-mock-adapter`, `nos_adapter::mock`).
//!
//! The mock speaks the real `nos.adapter.v1` protocol over a Unix socket. These tests drive it
//! with the generated gRPC client, either in-process (`MockAdapter::spawn_in_process`) or as a
//! real child process (the `nos-mock-adapter` binary). Tokens, device names, transaction
//! identifiers and passwords are random per run. Waits are on events (a response, a socket
//! appearing, a process exiting) with a wide guard delay, never on a duration threshold.

use std::error::Error;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use nos_adapter::mock::{MockAdapter, MockHandle, MockScript};
use nos_adapter::protocol::v1::adapter_client::AdapterClient;
use nos_adapter::protocol::v1::{
    AbortRequest, AdapterFault, Change, ChangeOp, CommitRequest, CommitResponse, ConnectRequest,
    Credentials, DescribeRequest, FaultEffect, FingerprintKind, FingerprintRequest,
    GetConfigRequest, NotificationKind, NotificationSeverity, NotificationsRequest, PingRequest,
    PrepareRequest, PrepareResponse, RevertRequest, RollbackStrategy,
};
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Request};
use tower::service_fn;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);

/// Scripted configuration of the contract (WP1103T), as a YAML script.
const DEFAULT_SCRIPT: &str = r#"
capabilities: { atomic_commit: true, rollback: native, fingerprint: hash_of_config, fingerprint_cheap: true, notifications: true, state_data: true, actions: true }
devices:
  r1: { config: { "example:system": { "name": "r1" } }, state: {} }
fail_points:
  - { rpc: Commit, device: r1, nth: 1, fault: { code: REJECTED_BY_DEVICE, message: "refused", effect: UNCHANGED } }
notifications:
  - { after_ms: 10, device: r1, kind: ALARM, severity: major, payload: {} }
chaos: { never_listen: false, crash_on_call: null, crash_exit_code: 3, ignore_ping: false, print_secrets_to_stdout: false, flood_stdout_lines: 0, protocol_version: 1 }
"#;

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
        let path = std::env::temp_dir().join(format!("nm{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn socket(&self) -> R<PathBuf> {
        let path = self.0.join(format!("{}.sock", random_hex(3)?));
        assert!(path.as_os_str().len() <= 107, "socket path too long");
        Ok(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn script() -> R<MockScript> {
    Ok(yaml_serde::from_str(DEFAULT_SCRIPT)?)
}

/// The contract script without its fail point and without notifications.
fn plain_script() -> R<MockScript> {
    let mut s = script()?;
    s.fail_points.clear();
    s.notifications.clear();
    Ok(s)
}

// ------------------------------------------------------------------ gRPC client over a Unix socket

struct Cli {
    inner: AdapterClient<Channel>,
    token: Option<String>,
}

async fn open_channel(socket: &Path) -> R<Channel> {
    let path = socket.to_path_buf();
    let channel = Endpoint::try_from("http://[::]:50051")?
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = path.clone();
            async move {
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                    UnixStream::connect(path).await?,
                ))
            }
        }))
        .await?;
    Ok(channel)
}

/// Opens the channel, retrying until the server accepts (guard delay), then wraps it.
async fn open_cli_retry(socket: &Path, token: Option<&str>) -> R<Cli> {
    let start = Instant::now();
    loop {
        match open_channel(socket).await {
            Ok(channel) => {
                return Ok(Cli {
                    inner: AdapterClient::new(channel),
                    token: token.map(str::to_owned),
                });
            }
            Err(e) if start.elapsed() > GUARD => return Err(e),
            Err(_) => tokio::time::sleep(POLL).await,
        }
    }
}

impl Cli {
    fn req<T>(&self, message: T) -> R<Request<T>> {
        let mut request = Request::new(message);
        if let Some(token) = &self.token {
            request.metadata_mut().insert(
                "nos-adapter-token",
                MetadataValue::try_from(token.as_str())?,
            );
        }
        request.metadata_mut().insert(
            "traceparent",
            MetadataValue::from_static("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"),
        );
        Ok(request)
    }

    async fn describe(&mut self) -> R<nos_adapter::protocol::v1::Capabilities> {
        let request = self.req(DescribeRequest {})?;
        let response = self.inner.describe(request).await?.into_inner();
        no_fault(&response.fault)?;
        Ok(response
            .capabilities
            .ok_or("Describe without capabilities")?)
    }

    async fn connect(&mut self, device: &str, password: &str) -> R {
        let mut credentials = Credentials {
            username: "tester".to_owned(),
            ..Default::default()
        };
        credentials
            .secrets
            .insert("password".to_owned(), password.as_bytes().to_vec());
        let request = self.req(ConnectRequest {
            device: device.to_owned(),
            address: "192.0.2.10".to_owned(),
            port: 830,
            settings_json: "{}".to_owned(),
            credentials: Some(credentials),
        })?;
        let response = self.inner.connect(request).await?.into_inner();
        no_fault(&response.fault)
    }

    async fn get_config(&mut self, device: &str) -> R<Value> {
        let request = self.req(GetConfigRequest {
            device: device.to_owned(),
            filter: Vec::new(),
        })?;
        let response = self.inner.get_config(request).await?.into_inner();
        no_fault(&response.fault)?;
        Ok(serde_json::from_str(&response.data_json)?)
    }

    async fn prepare(
        &mut self,
        device: &str,
        txn: &str,
        changes: Vec<Change>,
        dry_run: bool,
    ) -> R<PrepareResponse> {
        let request = self.req(PrepareRequest {
            device: device.to_owned(),
            transaction_id: txn.to_owned(),
            changes,
            desired_config_json: String::new(),
            dry_run,
        })?;
        Ok(self.inner.prepare(request).await?.into_inner())
    }

    async fn commit(&mut self, device: &str, txn: &str, token: &str) -> R<CommitResponse> {
        let request = self.req(CommitRequest {
            device: device.to_owned(),
            transaction_id: txn.to_owned(),
            token: token.to_owned(),
        })?;
        Ok(self.inner.commit(request).await?.into_inner())
    }

    async fn abort(&mut self, device: &str, txn: &str, token: &str) -> R<Option<AdapterFault>> {
        let request = self.req(AbortRequest {
            device: device.to_owned(),
            transaction_id: txn.to_owned(),
            token: token.to_owned(),
        })?;
        Ok(self.inner.abort(request).await?.into_inner().fault)
    }

    async fn revert(
        &mut self,
        device: &str,
        txn: &str,
        revert_token: &str,
    ) -> R<Option<AdapterFault>> {
        let request = self.req(RevertRequest {
            device: device.to_owned(),
            transaction_id: txn.to_owned(),
            revert_token: revert_token.to_owned(),
        })?;
        Ok(self.inner.revert(request).await?.into_inner().fault)
    }

    async fn fingerprint(&mut self, device: &str) -> R<String> {
        let request = self.req(FingerprintRequest {
            device: device.to_owned(),
        })?;
        let response = self.inner.fingerprint(request).await?.into_inner();
        no_fault(&response.fault)?;
        assert_eq!(response.kind, FingerprintKind::HashOfConfig as i32);
        assert!(!response.value.is_empty(), "empty fingerprint");
        Ok(response.value)
    }
}

fn no_fault(fault: &Option<AdapterFault>) -> R {
    match fault {
        None => Ok(()),
        Some(f) => Err(format!("unexpected fault {}: {}", f.code, f.message).into()),
    }
}

/// Change that replaces the system name.
fn rename(name: &str) -> Change {
    Change {
        path: "/example:system/name".to_owned(),
        op: ChangeOp::Replace as i32,
        value_json: format!("\"{name}\""),
        order: 0,
    }
}

fn system_name(config: &Value) -> Option<&str> {
    config.get("example:system")?.get("name")?.as_str()
}

// ------------------------------------------------------------------ in-process fixture

struct Fx {
    _dir: TestDir,
    handle: MockHandle,
    cli: Cli,
    token: String,
}

async fn fixture(script: MockScript) -> R<Fx> {
    let dir = TestDir::new()?;
    let token = random_hex(32)?;
    let handle = MockAdapter::spawn_in_process(dir.path(), &token, script).await?;
    let cli = open_cli_retry(handle.socket_path(), Some(&token)).await?;
    Ok(Fx {
        _dir: dir,
        handle,
        cli,
        token,
    })
}

/// Prepares then commits a rename of `device` and returns the commit response.
async fn apply_rename(fx: &mut Fx, device: &str, name: &str) -> R<CommitResponse> {
    let txn = random_hex(8)?;
    let prepared = fx
        .cli
        .prepare(device, &txn, vec![rename(name)], false)
        .await?;
    no_fault(&prepared.fault)?;
    assert!(!prepared.token.is_empty(), "Prepare returned no token");
    fx.cli.commit(device, &txn, &prepared.token).await
}

// ------------------------------------------------------------------ child process fixture

struct Proc {
    child: Child,
    socket: PathBuf,
    token: String,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn mock_binary() -> &'static str {
    env!("CARGO_BIN_EXE_nos-mock-adapter")
}

fn write_script(dir: &TestDir, script: &MockScript) -> R<PathBuf> {
    let path = dir.path().join(format!("{}.yaml", random_hex(3)?));
    std::fs::write(&path, yaml_serde::to_string(script)?)?;
    Ok(path)
}

fn spawn_binary(
    dir: &TestDir,
    script: &MockScript,
    extra_env: &[(&str, &str)],
    stdout: Stdio,
) -> R<Proc> {
    let socket = dir.socket()?;
    let token = random_hex(32)?;
    let script_path = write_script(dir, script)?;
    let mut command = Command::new(mock_binary());
    command
        .env_clear()
        .env("NOS_ADAPTER_SOCKET", &socket)
        .env("NOS_ADAPTER_TOKEN", &token)
        .env("NOS_ADAPTER_NAME", "mock")
        .env("NOS_ADAPTER_PROTOCOL", "nos.adapter.v1")
        .arg("--script")
        .arg(&script_path)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::null());
    for (name, value) in extra_env {
        command.env(name, value);
    }
    Ok(Proc {
        child: command.spawn()?,
        socket,
        token,
    })
}

/// Waits until the socket exists, failing early when the process has already exited.
async fn wait_socket(proc: &mut Proc) -> R {
    let start = Instant::now();
    loop {
        if proc.socket.exists() {
            return Ok(());
        }
        if let Some(status) = proc.child.try_wait()? {
            return Err(format!("mock exited before listening: {status}").into());
        }
        if start.elapsed() > GUARD {
            return Err("socket never appeared".into());
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn wait_exit(child: &mut Child) -> R<ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if start.elapsed() > GUARD {
            return Err("process did not exit".into());
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn cli_for(proc: &mut Proc) -> R<Cli> {
    wait_socket(proc).await?;
    open_cli_retry(&proc.socket, Some(&proc.token)).await
}

// ================================================================== tests

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn mock_refuses_calls_without_the_token() -> R {
    let fx = fixture(script()?).await?;
    let wrong = random_hex(32)?;
    assert_ne!(wrong, fx.token);

    let mut anonymous = open_cli_retry(fx.handle.socket_path(), None).await?;
    let status = anonymous
        .describe()
        .await
        .err()
        .ok_or("call without token succeeded")?;
    let status = status
        .downcast::<tonic::Status>()
        .map_err(|_| "not a gRPC status")?;
    assert_eq!(status.code(), Code::Unauthenticated);

    let mut forged = open_cli_retry(fx.handle.socket_path(), Some(&wrong)).await?;
    let status = forged
        .describe()
        .await
        .err()
        .ok_or("call with wrong token succeeded")?;
    let status = status
        .downcast::<tonic::Status>()
        .map_err(|_| "not a gRPC status")?;
    assert_eq!(status.code(), Code::Unauthenticated);

    let mut genuine = open_cli_retry(fx.handle.socket_path(), Some(&fx.token)).await?;
    genuine.describe().await?;
    Ok(())
}

// exigence: NSO-DEVICE-NEDID-01
#[tokio::test]
async fn mock_describe_returns_the_scripted_capabilities() -> R {
    let mut fx = fixture(script()?).await?;
    let caps = fx.cli.describe().await?;
    assert_eq!(caps.protocol_version, 1);
    assert!(caps.atomic_commit);
    assert_eq!(caps.rollback, RollbackStrategy::Native as i32);
    assert_eq!(caps.fingerprint, FingerprintKind::HashOfConfig as i32);
    assert!(caps.fingerprint_cheap);
    assert!(caps.notifications);
    assert!(caps.state_data);
    assert!(caps.actions);
    assert!(!caps.needs_full_config);
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn mock_connect_then_get_config_round_trip() -> R {
    let mut fx = fixture(script()?).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    let config = fx.cli.get_config("r1").await?;
    assert_eq!(config, json!({ "example:system": { "name": "r1" } }));
    Ok(())
}

// exigence: NSO-DEVICE-NEDID-01
#[tokio::test]
async fn mock_serves_several_devices_in_one_process() -> R {
    let mut s = plain_script()?;
    let second = serde_json::from_value(json!({
        "config": { "example:system": { "name": "r2" } },
        "state": {}
    }))?;
    s.devices.insert("r2".to_owned(), second);
    let mut fx = fixture(s).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    fx.cli.connect("r2", &random_hex(8)?).await?;

    let renamed = format!("r2-{}", random_hex(4)?);
    let commit = apply_rename(&mut fx, "r2", &renamed).await?;
    no_fault(&commit.fault)?;

    let r1 = fx.cli.get_config("r1").await?;
    let r2 = fx.cli.get_config("r2").await?;
    assert_eq!(system_name(&r1), Some("r1"));
    assert_eq!(system_name(&r2), Some(renamed.as_str()));
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn mock_prepare_then_commit_changes_the_config() -> R {
    let mut fx = fixture(plain_script()?).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    let name = format!("r1-{}", random_hex(4)?);
    let txn = random_hex(8)?;

    let prepared = fx
        .cli
        .prepare("r1", &txn, vec![rename(&name)], false)
        .await?;
    no_fault(&prepared.fault)?;
    assert!(!prepared.token.is_empty());
    let before_commit = fx.cli.get_config("r1").await?;
    assert_eq!(
        system_name(&before_commit),
        Some("r1"),
        "Prepare must not change the config"
    );

    let commit = fx.cli.commit("r1", &txn, &prepared.token).await?;
    no_fault(&commit.fault)?;
    let after = fx.cli.get_config("r1").await?;
    assert_eq!(system_name(&after), Some(name.as_str()));
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn mock_prepare_then_abort_leaves_the_config_unchanged() -> R {
    let mut fx = fixture(plain_script()?).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    let txn = random_hex(8)?;
    let prepared = fx
        .cli
        .prepare(
            "r1",
            &txn,
            vec![rename(&format!("x-{}", random_hex(4)?))],
            false,
        )
        .await?;
    no_fault(&prepared.fault)?;

    let first = fx.cli.abort("r1", &txn, &prepared.token).await?;
    assert!(first.is_none(), "first Abort returned {first:?}");
    let config = fx.cli.get_config("r1").await?;
    assert_eq!(system_name(&config), Some("r1"));

    let second = fx.cli.abort("r1", &txn, &prepared.token).await?;
    assert!(second.is_none(), "second Abort returned {second:?}");
    Ok(())
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn mock_commit_then_revert_restores_the_previous_config() -> R {
    let mut fx = fixture(plain_script()?).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    let before = fx.cli.get_config("r1").await?;
    let name = format!("r1-{}", random_hex(4)?);
    let txn = random_hex(8)?;
    let prepared = fx
        .cli
        .prepare("r1", &txn, vec![rename(&name)], false)
        .await?;
    no_fault(&prepared.fault)?;
    let commit = fx.cli.commit("r1", &txn, &prepared.token).await?;
    no_fault(&commit.fault)?;
    assert!(
        !commit.revert_token.is_empty(),
        "Commit returned no revert token"
    );
    assert!(commit.steps_applied >= 1);
    let changed = fx.cli.get_config("r1").await?;
    assert_eq!(system_name(&changed), Some(name.as_str()));

    let first = fx.cli.revert("r1", &txn, &commit.revert_token).await?;
    assert!(first.is_none(), "first Revert returned {first:?}");
    assert_eq!(fx.cli.get_config("r1").await?, before);

    let second = fx.cli.revert("r1", &txn, &commit.revert_token).await?;
    assert!(second.is_none(), "second Revert returned {second:?}");
    assert_eq!(fx.cli.get_config("r1").await?, before);
    Ok(())
}

// exigence: NSO-TXN-DRYRUN-03
#[tokio::test]
async fn mock_dry_run_prepare_has_no_effect_and_returns_the_plan() -> R {
    let mut fx = fixture(plain_script()?).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    let before = fx.cli.get_config("r1").await?;
    let txn = random_hex(8)?;
    let prepared = fx
        .cli
        .prepare(
            "r1",
            &txn,
            vec![rename(&format!("d-{}", random_hex(4)?))],
            true,
        )
        .await?;
    no_fault(&prepared.fault)?;
    assert!(!prepared.plan.is_empty(), "dry run returned no plan");
    assert!(prepared.plan.iter().all(|step| !step.text.is_empty()));
    assert_eq!(fx.cli.get_config("r1").await?, before);

    // No preparation state was kept: committing it must not succeed and must not change anything.
    match fx.cli.commit("r1", &txn, &prepared.token).await {
        Err(_) => {}
        Ok(response) => {
            let fault = response.fault.ok_or("commit after a dry run succeeded")?;
            assert_eq!(fault.effect, FaultEffect::Unchanged as i32);
        }
    }
    assert_eq!(fx.cli.get_config("r1").await?, before);
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn mock_fail_point_fires_on_the_nth_call_of_a_device() -> R {
    let mut s = script()?;
    s.notifications.clear();
    let second = serde_json::from_value(json!({
        "config": { "example:system": { "name": "r2" } },
        "state": {}
    }))?;
    s.devices.insert("r2".to_owned(), second);
    let mut fx = fixture(s).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    fx.cli.connect("r2", &random_hex(8)?).await?;

    // The fail point targets r1 only: the first Commit on r2 passes.
    let other = apply_rename(&mut fx, "r2", &format!("r2-{}", random_hex(4)?)).await?;
    no_fault(&other.fault)?;

    // First Commit on r1: the scripted fault.
    let refused_name = format!("r1-{}", random_hex(4)?);
    let first = apply_rename(&mut fx, "r1", &refused_name).await?;
    let fault = first.fault.ok_or("first Commit on r1 did not fault")?;
    assert_eq!(
        fault.code,
        nos_adapter::protocol::v1::FaultCode::RejectedByDevice as i32
    );
    assert_eq!(fault.message, "refused");
    assert_eq!(fault.effect, FaultEffect::Unchanged as i32);
    let unchanged = fx.cli.get_config("r1").await?;
    assert_eq!(system_name(&unchanged), Some("r1"));

    // Second Commit on r1: passes.
    let accepted_name = format!("r1-{}", random_hex(4)?);
    let second = apply_rename(&mut fx, "r1", &accepted_name).await?;
    no_fault(&second.fault)?;
    let changed = fx.cli.get_config("r1").await?;
    assert_eq!(system_name(&changed), Some(accepted_name.as_str()));
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-01
#[tokio::test]
async fn mock_fingerprint_changes_when_the_config_changes() -> R {
    let mut fx = fixture(plain_script()?).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    let initial = fx.cli.fingerprint("r1").await?;
    assert_eq!(
        fx.cli.fingerprint("r1").await?,
        initial,
        "fingerprint must be stable"
    );

    let txn = random_hex(8)?;
    let prepared = fx
        .cli
        .prepare(
            "r1",
            &txn,
            vec![rename(&format!("f-{}", random_hex(4)?))],
            false,
        )
        .await?;
    no_fault(&prepared.fault)?;
    let commit = fx.cli.commit("r1", &txn, &prepared.token).await?;
    no_fault(&commit.fault)?;
    let changed = fx.cli.fingerprint("r1").await?;
    assert_ne!(changed, initial);

    let reverted = fx.cli.revert("r1", &txn, &commit.revert_token).await?;
    assert!(reverted.is_none());
    assert_eq!(fx.cli.fingerprint("r1").await?, initial);
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-01
#[tokio::test]
async fn mock_out_of_band_change_in_script_changes_the_fingerprint() -> R {
    let mut fx = fixture(plain_script()?).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;
    let initial = fx.cli.fingerprint("r1").await?;
    let before_calls = fx.handle.calls("Commit");

    let name = format!("oob-{}", random_hex(4)?);
    fx.handle
        .change_out_of_band("r1", json!({ "example:system": { "name": name } }))?;

    let changed = fx.cli.fingerprint("r1").await?;
    assert_ne!(changed, initial);
    let config = fx.cli.get_config("r1").await?;
    assert_eq!(system_name(&config), Some(name.as_str()));
    assert_eq!(
        fx.handle.calls("Commit"),
        before_calls,
        "no Commit was issued"
    );
    Ok(())
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn mock_journal_records_every_call_without_secrets() -> R {
    let mut fx = fixture(plain_script()?).await?;
    let password = format!("pw-{}", random_hex(12)?);
    fx.cli.describe().await?;
    fx.cli.connect("r1", &password).await?;
    fx.cli.get_config("r1").await?;
    fx.cli.get_config("r1").await?;
    fx.cli.fingerprint("r1").await?;

    let journal = fx.handle.journal();
    let rpcs: Vec<&str> = journal.iter().map(|e| e.rpc.as_str()).collect();
    assert_eq!(
        rpcs,
        [
            "Describe",
            "Connect",
            "GetConfig",
            "GetConfig",
            "Fingerprint"
        ]
    );
    assert_eq!(journal[0].device, None);
    for entry in &journal[1..] {
        assert_eq!(entry.device.as_deref(), Some("r1"));
    }
    assert!(journal.iter().all(|e| e.ts_ms > 0));
    assert!(journal.windows(2).all(|w| w[0].ts_ms <= w[1].ts_ms));
    assert_eq!(fx.handle.calls("GetConfig"), 2);
    assert_eq!(fx.handle.calls("Connect"), 1);
    assert_eq!(fx.handle.calls("Prepare"), 0);

    // JSON-lines form: one object per call with `rpc`, `device`, `args`, `ts_ms`.
    let mut lines = String::new();
    for entry in &journal {
        let line = serde_json::to_string(entry)?;
        let object: Value = serde_json::from_str(&line)?;
        for key in ["rpc", "device", "args", "ts_ms"] {
            assert!(
                object.get(key).is_some(),
                "journal line without `{key}`: {line}"
            );
        }
        lines.push_str(&line);
        lines.push('\n');
    }
    assert!(
        !lines.contains(&password),
        "password leaked into the journal"
    );
    assert!(!lines.contains(&fx.token), "token leaked into the journal");
    Ok(())
}

// exigence: NSO-DEVICE-NOTIF-02
#[tokio::test]
async fn mock_emits_the_scripted_notifications_in_order() -> R {
    let mut s = plain_script()?;
    s.notifications = serde_json::from_value(json!([
        { "after_ms": 10, "device": "r1", "kind": "ALARM", "severity": "major", "payload": {} },
        { "after_ms": 20, "device": "r1", "kind": "EVENT", "severity": "warning", "payload": { "n": 2 } },
        { "after_ms": 30, "device": "r1", "kind": "CONFIG_CHANGE", "severity": "minor", "payload": {} }
    ]))?;
    let mut fx = fixture(s).await?;
    fx.cli.connect("r1", &random_hex(8)?).await?;

    let request = fx.cli.req(NotificationsRequest {
        devices: vec!["r1".to_owned()],
    })?;
    let mut stream = fx.cli.inner.notifications(request).await?.into_inner();
    let mut received = Vec::new();
    for _ in 0..3 {
        let item = tokio::time::timeout(GUARD, stream.message())
            .await
            .map_err(|_| "notification never arrived")??
            .ok_or("stream ended early")?;
        received.push(item);
    }
    assert!(received.iter().all(|n| n.device == "r1"));
    assert!(
        received.windows(2).all(|w| w[0].sequence < w[1].sequence),
        "sequence numbers must increase"
    );
    let kinds: Vec<i32> = received.iter().map(|n| n.kind).collect();
    assert_eq!(
        kinds,
        [
            NotificationKind::Alarm as i32,
            NotificationKind::Event as i32,
            NotificationKind::ConfigChange as i32
        ]
    );
    assert_eq!(received[0].severity, NotificationSeverity::Major as i32);
    assert_eq!(received[1].severity, NotificationSeverity::Warning as i32);
    let payload: Value = serde_json::from_str(&received[1].payload_json)?;
    assert_eq!(payload, json!({ "n": 2 }));
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn mock_capabilities_non_transactional_script_reports_no_atomic_commit() -> R {
    let mut s = plain_script()?;
    s.capabilities.atomic_commit = false;
    s.capabilities.rollback = "inverse_commands".to_owned();
    s.capabilities.fingerprint = "none".to_owned();
    s.capabilities.fingerprint_cheap = false;
    s.capabilities.notifications = false;
    s.capabilities.state_data = false;
    s.capabilities.actions = false;
    let mut fx = fixture(s).await?;
    let caps = fx.cli.describe().await?;
    assert!(!caps.atomic_commit);
    assert_eq!(caps.rollback, RollbackStrategy::InverseCommands as i32);
    assert_eq!(caps.fingerprint, FingerprintKind::None as i32);
    assert!(!caps.fingerprint_cheap);
    assert!(!caps.notifications);
    assert!(!caps.state_data);
    assert!(!caps.actions);
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn mock_process_chaos_never_listen_leaves_no_socket() -> R {
    let dir = TestDir::new()?;
    let mut silent_script = plain_script()?;
    silent_script.chaos.never_listen = true;
    let mut silent = spawn_binary(&dir, &silent_script, &[], Stdio::null())?;

    // Control process: once it listens, the silent one has had the same chance to do so.
    let mut control = spawn_binary(&dir, &plain_script()?, &[], Stdio::null())?;
    wait_socket(&mut control).await?;
    let mut control_cli = open_cli_retry(&control.socket, Some(&control.token)).await?;
    control_cli.describe().await?;

    assert!(!silent.socket.exists(), "never_listen created the socket");
    assert!(
        silent.child.try_wait()?.is_none(),
        "the never_listen process must keep running"
    );
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn mock_process_chaos_crash_on_call_exits_with_code() -> R {
    let dir = TestDir::new()?;
    let mut s = plain_script()?;
    s.chaos.crash_on_call = Some("Prepare".to_owned());
    s.chaos.crash_exit_code = 7;
    let mut proc = spawn_binary(&dir, &s, &[], Stdio::null())?;
    let mut cli = cli_for(&mut proc).await?;
    cli.connect("r1", &random_hex(8)?).await?;
    // Other calls do not crash it.
    cli.get_config("r1").await?;
    assert!(proc.child.try_wait()?.is_none(), "crashed before Prepare");

    let _ = cli
        .prepare(
            "r1",
            &random_hex(8)?,
            vec![rename(&format!("c-{}", random_hex(4)?))],
            false,
        )
        .await;
    let status = wait_exit(&mut proc.child).await?;
    assert_eq!(status.code(), Some(7));
    Ok(())
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn mock_process_chaos_prints_token_and_env_names_to_stdout() -> R {
    let dir = TestDir::new()?;
    let mut s = plain_script()?;
    s.chaos.print_secrets_to_stdout = true;
    let extra_name = format!("NOS_TEST_{}", random_hex(4)?.to_uppercase());
    let mut proc = spawn_binary(
        &dir,
        &s,
        &[(extra_name.as_str(), "literal")],
        Stdio::piped(),
    )?;
    let stdout = proc.child.stdout.take().ok_or("stdout not piped")?;
    let (sender, receiver) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });

    // Collect lines until the token and the three expected names have been seen (or output ends).
    let mut seen = String::new();
    let wanted = [
        proc.token.clone(),
        "NOS_ADAPTER_SOCKET".to_owned(),
        "NOS_ADAPTER_TOKEN".to_owned(),
        extra_name.clone(),
    ];
    let start = Instant::now();
    while !wanted.iter().all(|w| seen.contains(w.as_str())) {
        let remaining = GUARD.saturating_sub(start.elapsed());
        match receiver.recv_timeout(remaining) {
            Ok(line) => {
                seen.push_str(&line);
                seen.push('\n');
            }
            Err(_) => break,
        }
    }
    for item in &wanted {
        assert!(
            seen.contains(item.as_str()),
            "stdout does not mention {item}"
        );
    }
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn mock_process_chaos_ignore_ping_makes_ping_time_out() -> R {
    let dir = TestDir::new()?;
    let mut s = plain_script()?;
    s.chaos.ignore_ping = true;
    let mut deaf = spawn_binary(&dir, &s, &[], Stdio::null())?;
    let mut deaf_cli = cli_for(&mut deaf).await?;
    // Other calls are answered: the process is alive and serving.
    deaf_cli.describe().await?;
    let request = deaf_cli.req(PingRequest {})?;
    let outcome = tokio::time::timeout(Duration::from_secs(2), deaf_cli.inner.ping(request)).await;
    assert!(
        outcome.is_err(),
        "Ping was answered although ignore_ping is set"
    );

    // Control: a normal mock answers Ping.
    let mut normal = spawn_binary(&dir, &plain_script()?, &[], Stdio::null())?;
    let mut normal_cli = cli_for(&mut normal).await?;
    let request = normal_cli.req(PingRequest {})?;
    let answer = tokio::time::timeout(GUARD, normal_cli.inner.ping(request))
        .await
        .map_err(|_| "control Ping not answered")??;
    assert!(answer.into_inner().adapter_time_ms > 0);
    Ok(())
}

// exigence: BRIEF-PROD-1
#[tokio::test]
async fn mock_binary_serves_the_unix_socket_named_by_the_environment() -> R {
    let dir = TestDir::new()?;
    let mut proc = spawn_binary(&dir, &script()?, &[], Stdio::null())?;
    let mut cli = cli_for(&mut proc).await?;
    let caps = cli.describe().await?;
    assert_eq!(caps.protocol_version, 1);
    assert!(caps.atomic_commit);

    let mut forged = open_cli_retry(&proc.socket, Some(&random_hex(32)?)).await?;
    let error = forged
        .describe()
        .await
        .err()
        .ok_or("wrong token accepted")?;
    let status = error
        .downcast::<tonic::Status>()
        .map_err(|_| "not a gRPC status")?;
    assert_eq!(status.code(), Code::Unauthenticated);
    Ok(())
}

// exigence: BRIEF-PROD-1
#[tokio::test]
async fn mock_binary_exits_when_its_parent_dies() -> R {
    let dir = TestDir::new()?;
    let socket = dir.socket()?;
    let token = random_hex(32)?;
    let script_path = write_script(&dir, &plain_script()?)?;
    // The shell is the parent of the mock; it prints the mock's pid and waits for it.
    let line = format!(
        "'{}' --script '{}' & echo $!; wait",
        mock_binary(),
        script_path.display()
    );
    let mut parent = Command::new("/bin/sh")
        .arg("-c")
        .arg(line)
        .env_clear()
        .env("NOS_ADAPTER_SOCKET", &socket)
        .env("NOS_ADAPTER_TOKEN", &token)
        .env("NOS_ADAPTER_NAME", "mock")
        .env("NOS_ADAPTER_PROTOCOL", "nos.adapter.v1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = parent.stdout.take().ok_or("stdout not piped")?;
    let mut pid_line = String::new();
    BufReader::new(stdout).read_line(&mut pid_line)?;
    let pid: u32 = pid_line.trim().parse()?;
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));

    // Wait until the mock serves, then remove its parent.
    let mut cli = open_cli_retry(&socket, Some(&token)).await?;
    cli.describe().await?;
    assert!(
        process_alive(&proc_dir),
        "mock not running before the parent died"
    );
    parent.kill()?;
    parent.wait()?;

    let start = Instant::now();
    while process_alive(&proc_dir) {
        if start.elapsed() > GUARD {
            let _ = Command::new("kill").arg(pid.to_string()).status();
            return Err("the mock outlived its parent".into());
        }
        tokio::time::sleep(POLL).await;
    }
    Ok(())
}

/// True while the process exists and is not a zombie.
fn process_alive(proc_dir: &Path) -> bool {
    match std::fs::read_to_string(proc_dir.join("stat")) {
        Err(_) => false,
        Ok(stat) => stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next().map(|s| s != "Z"))
            .unwrap_or(false),
    }
}
