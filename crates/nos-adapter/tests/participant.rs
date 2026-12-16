//! Locked tests of WP1108T: `AdapterParticipant`, one adapter-managed device inside a NOS
//! transaction (`nos_adapter::participant`).
//!
//! Every test drives the real gRPC client (`GrpcBackend`) against the scripted mock adapter
//! (`MockAdapter::spawn_in_process`), through a thin recording wrapper (`Tap`) that sees the
//! exact `Prepare` arguments (the mock journal only keeps paths and operations) and can append a
//! sensitive native step (the mock never produces one). The live configuration of a device is
//! read back through an independent observer client that never connects the device itself.
//! Device names, tokens, configuration values, secrets and environment variable names are random
//! per run. Waits are on events (a response), never on a duration; the only delay is the wide
//! guard that bounds a hung call.
//!
//! Choices made where the contract is open (also listed in `agentwork/reports/wp1108t.md`):
//! - the participant has no store handle, so the "stored annex" it compares with in
//!   `check_in_sync` is what it memorized from its own last `commit`: the fingerprint returned in
//!   `CommitExternal` (adapter with a fingerprint) or the configuration read back after the commit
//!   (adapter without fingerprint);
//! - the `transaction_id` sent to the adapter is `IdTransaction::to_string()`, in `Prepare` and
//!   `Commit`;
//! - changes use `Create` / `Replace` / `Delete` for a created / modified / deleted node, in the
//!   order of the NOS difference (the mapping used by `nos_adapter::sync::dry_run_native`);
//! - after a `commit` ends `Uncertain`, the participant makes one best-effort `Revert` attempt
//!   (its failure is swallowed) and then reports itself out of sync: `check_in_sync` answers
//!   `Ok(false)` or `Err(ExternalOutOfSync)`;
//! - a process that dies between `prepare` and `commit` is simulated by stopping the in-process
//!   mock (the socket goes away); the commit then fails with effect `Unchanged` because nothing
//!   was sent.

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nos_adapter::backend::{
    AdapterBackend, BackendFuture, Capabilities, Change, ChangeOp, CommitOutcome, ConnectionTarget,
    FingerprintKind, FingerprintValue, NotificationStream, PingOutcome, PreparedPlan,
};
use nos_adapter::client::{GrpcBackend, GrpcClientConfig};
use nos_adapter::credentials::{CredentialRefs, Credentials};
use nos_adapter::errors::AdapterError;
use nos_adapter::mock::{
    MockAdapter, MockCapabilitiesSpec, MockDeviceSpec, MockFailPoint, MockFaultSpec, MockHandle,
    MockScript,
};
use nos_adapter::participant::{AdapterParticipant, EnvLookup, guarantee_of};
use nos_adapter::protocol::{MAX_MESSAGE_BYTES, RPC_DEADLINES};
use nos_data::codec_json::{JsonDecodingContext, JsonDecodingOptions, decoder_json};
use nos_data::diff::{ChangeKind, Difference, diff};
use nos_data::tree::DataTree;
use nos_store::engine::DeviceId;
use nos_txn::errors::{EffectOnDevice, ExternalTxnError};
use nos_txn::participant::{
    CommitExternal, ExternalParticipant, Guarantee, NativeStep, PreparedExternal, RollbackStrategy,
};
use nos_txn::tracked::IdTransaction;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use serde_json::{Map, Value, json};

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);

const MODULE_YANG: &str = r#"module example {
  yang-version 1.1;
  namespace "urn:example:wp1108t";
  prefix ex;
  container system {
    leaf name { type string; }
    leaf contact { type string; }
    leaf location { type string; }
  }
}
"#;

// ------------------------------------------------------------------ random values, directories

/// `n` random bytes rendered in lowercase hexadecimal (read from the system random source).
fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn rnd(prefix: &str) -> R<String> {
    Ok(format!("{prefix}-{}", random_hex(4)?))
}

/// Temporary directory (mode 0700, short path), removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> R<Self> {
        let path = std::env::temp_dir().join(format!("pt{}", random_hex(4)?));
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

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ------------------------------------------------------------------ recording wrapper

/// Arguments of one `Prepare` call as received by the backend.
#[derive(Debug, Clone)]
struct PrepareCall {
    transaction_id: String,
    changes: Vec<Change>,
    desired_config_json: Option<String>,
    dry_run: bool,
}

/// Arguments of one `Commit` call.
#[derive(Debug, Clone)]
struct CommitCall {
    transaction_id: String,
    token: String,
}

/// Delegating backend that records the `Prepare` / `Commit` arguments and may append one extra
/// native step to every plan.
struct Tap {
    inner: GrpcBackend,
    extra_step: Option<NativeStep>,
    prepares: Mutex<Vec<PrepareCall>>,
    commits: Mutex<Vec<CommitCall>>,
}

impl AdapterBackend for Tap {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        self.inner.describe()
    }

    fn connect<'a>(
        &'a self,
        target: &'a ConnectionTarget,
        credentials: &'a Credentials,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        self.inner.connect(target, credentials)
    }

    fn disconnect<'a>(&'a self, device: &'a str) -> BackendFuture<'a, Result<(), AdapterError>> {
        self.inner.disconnect(device)
    }

    fn get_config<'a>(
        &'a self,
        device: &'a str,
        filter: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        self.inner.get_config(device, filter)
    }

    fn get_state<'a>(
        &'a self,
        device: &'a str,
        paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        self.inner.get_state(device, paths)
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
            lock(&self.prepares).push(PrepareCall {
                transaction_id: transaction_id.to_owned(),
                changes: changes.to_vec(),
                desired_config_json: desired_config_json.map(str::to_owned),
                dry_run,
            });
            let mut plan = self
                .inner
                .prepare(
                    device,
                    transaction_id,
                    changes,
                    desired_config_json,
                    dry_run,
                )
                .await?;
            if let Some(step) = &self.extra_step {
                plan.plan.push(step.clone());
            }
            Ok(plan)
        })
    }

    fn commit<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        token: &'a str,
    ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>> {
        lock(&self.commits).push(CommitCall {
            transaction_id: transaction_id.to_owned(),
            token: token.to_owned(),
        });
        self.inner.commit(device, transaction_id, token)
    }

    fn abort<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        self.inner.abort(device, transaction_id, token)
    }

    fn revert<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        revert_token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        self.inner.revert(device, transaction_id, revert_token)
    }

    fn fingerprint<'a>(
        &'a self,
        device: &'a str,
    ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>> {
        self.inner.fingerprint(device)
    }

    fn action<'a>(
        &'a self,
        device: &'a str,
        path: &'a str,
        input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        self.inner.action(device, path, input_json)
    }

    fn notifications<'a>(
        &'a self,
        devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        self.inner.notifications(devices)
    }

    fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>> {
        self.inner.ping()
    }
}

// ------------------------------------------------------------------ credentials

/// Credential environment: variable names, their random values, and a log of every lookup.
struct Creds {
    user_var: String,
    pass_var: String,
    user: String,
    pass: String,
    pass_present: bool,
    log: Arc<Mutex<Vec<String>>>,
}

impl Creds {
    fn new(pass_present: bool) -> R<Self> {
        Ok(Self {
            user_var: format!("NOS_T_USER_{}", random_hex(4)?.to_uppercase()),
            pass_var: format!("NOS_T_PASS_{}", random_hex(4)?.to_uppercase()),
            user: rnd("user")?,
            pass: rnd("pw")?,
            pass_present,
            log: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn refs(&self) -> CredentialRefs {
        let mut secrets = BTreeMap::new();
        secrets.insert("password".to_owned(), self.pass_var.clone());
        CredentialRefs::new(Some(self.user_var.clone()), secrets)
    }

    fn env(&self) -> EnvLookup {
        let log = Arc::clone(&self.log);
        let user_var = self.user_var.clone();
        let pass_var = self.pass_var.clone();
        let user = self.user.clone();
        let pass = self.pass.clone();
        let present = self.pass_present;
        Arc::new(move |name: &str| {
            lock(&log).push(name.to_owned());
            if name == user_var {
                Some(user.clone())
            } else if name == pass_var && present {
                Some(pass.clone())
            } else {
                None
            }
        })
    }

    fn lookups(&self) -> Vec<String> {
        lock(&self.log).clone()
    }
}

// ------------------------------------------------------------------ fixture

/// Fixture options.
struct Opts {
    atomic: bool,
    rollback: &'static str,
    fingerprint: &'static str,
    needs_full: bool,
    max_changes: u32,
    faults: Vec<MockFailPoint>,
    extra_step: Option<NativeStep>,
    devices: usize,
}

impl Opts {
    /// Atomic commit, native rollback, configuration hash, one device.
    fn new() -> Self {
        Self {
            atomic: true,
            rollback: "native",
            fingerprint: "hash_of_config",
            needs_full: false,
            max_changes: 10_000,
            faults: Vec::new(),
            extra_step: None,
            devices: 1,
        }
    }

    fn revertible(rollback: &'static str) -> Self {
        Self {
            atomic: false,
            rollback,
            ..Self::new()
        }
    }
}

fn fail_point(rpc: &str, code: &str, effect: &str, message: &str) -> MockFailPoint {
    MockFailPoint {
        rpc: rpc.to_owned(),
        device: None,
        nth: 1,
        fault: MockFaultSpec {
            code: code.to_owned(),
            message: message.to_owned(),
            effect: effect.to_owned(),
            retryable: false,
        },
    }
}

/// RFC 7951 configuration of the modeled container.
fn cfg(name: &str, contact: Option<&str>, location: Option<&str>) -> Value {
    let mut system = Map::new();
    system.insert("name".to_owned(), json!(name));
    if let Some(contact) = contact {
        system.insert("contact".to_owned(), json!(contact));
    }
    if let Some(location) = location {
        system.insert("location".to_owned(), json!(location));
    }
    json!({ "example:system": Value::Object(system) })
}

/// Node of `root` at the instance identifier `path` (`/example:system/name`).
fn value_at<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn schema() -> R<Arc<YangContext>> {
    let builder = ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang)?;
    Ok(Arc::new(builder.compile()?))
}

/// One transaction's inputs: identifier, desired tree and its difference with the live copy.
struct Job {
    tx: IdTransaction,
    desired: DataTree,
    difference: Difference,
    /// The desired configuration as JSON.
    value: Value,
}

struct Fx {
    _dir: TestDir,
    handle: Option<MockHandle>,
    tap: Arc<Tap>,
    observer: GrpcBackend,
    schema: Arc<YangContext>,
    devs: Vec<DeviceId>,
    /// Initial live configuration of each device.
    initial: Vec<Value>,
    creds: Creds,
}

async fn fixture(opts: Opts) -> R<Fx> {
    let run = random_hex(3)?;
    let mut devs = Vec::new();
    let mut initial = Vec::new();
    let mut devices = BTreeMap::new();
    for index in 0..opts.devices {
        let id = DeviceId::new(&format!("d{index}-{run}"))?;
        let value = cfg(&rnd("live")?, Some(&rnd("contact")?), None);
        devices.insert(
            id.to_string(),
            MockDeviceSpec {
                config: value.clone(),
                state: json!({}),
            },
        );
        devs.push(id);
        initial.push(value);
    }
    let script = MockScript {
        capabilities: MockCapabilitiesSpec {
            atomic_commit: opts.atomic,
            rollback: opts.rollback.to_owned(),
            fingerprint: opts.fingerprint.to_owned(),
            fingerprint_cheap: true,
            needs_full_config: opts.needs_full,
            max_changes_per_prepare: opts.max_changes,
            ..MockCapabilitiesSpec::default()
        },
        devices,
        fail_points: opts.faults,
        ..MockScript::default()
    };
    let dir = TestDir::new()?;
    let token = random_hex(32)?;
    let handle = MockAdapter::spawn_in_process(dir.path(), &token, script).await?;
    let config = || GrpcClientConfig {
        socket_path: handle.socket_path().to_path_buf(),
        token: token.clone(),
        max_message_bytes: MAX_MESSAGE_BYTES,
        deadlines: RPC_DEADLINES,
        notification_buffer: 256,
    };
    let tap = Arc::new(Tap {
        inner: GrpcBackend::connect(config()).await?,
        extra_step: opts.extra_step,
        prepares: Mutex::new(Vec::new()),
        commits: Mutex::new(Vec::new()),
    });
    let observer = GrpcBackend::connect(config()).await?;
    Ok(Fx {
        _dir: dir,
        handle: Some(handle),
        tap,
        observer,
        schema: schema()?,
        devs,
        initial,
        creds: Creds::new(true)?,
    })
}

impl Fx {
    fn handle(&self) -> R<&MockHandle> {
        self.handle
            .as_ref()
            .ok_or_else(|| "mock already stopped".into())
    }

    /// Stops the mock: the adapter "process" is gone.
    async fn stop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop().await;
        }
    }

    fn dev(&self, index: usize) -> R<&DeviceId> {
        self.devs.get(index).ok_or_else(|| "no such device".into())
    }

    fn initial(&self, index: usize) -> R<&Value> {
        self.initial
            .get(index)
            .ok_or_else(|| "no such device".into())
    }

    fn tree(&self, value: &Value) -> R<DataTree> {
        Ok(decoder_json(
            &self.schema,
            value.to_string().as_bytes(),
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )?)
    }

    /// Builds a participant for device `index` with the given credential environment.
    async fn participant_with(&self, index: usize, creds: &Creds) -> R<AdapterParticipant> {
        let dev = self.dev(index)?.clone();
        let target = ConnectionTarget {
            device: dev.to_string(),
            address: "192.0.2.10".to_owned(),
            port: 22,
            settings_json: "{}".to_owned(),
            host_fingerprint: None,
        };
        let backend: Arc<dyn AdapterBackend> = self.tap.clone();
        let caps = guard(backend.describe()).await??;
        Ok(AdapterParticipant::new(
            backend,
            dev,
            target,
            caps,
            Arc::clone(&self.schema),
            creds.refs(),
            creds.env(),
        ))
    }

    async fn participant(&self, index: usize) -> R<AdapterParticipant> {
        self.participant_with(index, &self.creds).await
    }

    fn job_for(&self, index: usize, value: Value) -> R<Job> {
        let current = self.tree(self.initial(index)?)?;
        let desired = self.tree(&value)?;
        let difference = diff(&current, &desired)?;
        Ok(Job {
            tx: IdTransaction::new(),
            desired,
            difference,
            value,
        })
    }

    /// Two modified leaves (`name`, `contact`).
    fn two_changes(&self, index: usize) -> R<Job> {
        self.job_for(index, cfg(&rnd("new")?, Some(&rnd("newc")?), None))
    }

    /// One modified leaf, one deleted leaf and one created leaf.
    fn three_changes(&self, index: usize) -> R<Job> {
        self.job_for(index, cfg(&rnd("new")?, None, Some(&rnd("loc")?)))
    }

    /// Live configuration of device `index`, read by the observer.
    async fn live(&self, index: usize) -> R<Value> {
        let dev = self.dev(index)?.to_string();
        let text = guard(self.observer.get_config(&dev, &[])).await??;
        Ok(serde_json::from_str(&text)?)
    }

    /// Number of recorded calls of `rpc` for device `index`.
    fn calls(&self, index: usize, rpc: &str) -> R<usize> {
        let dev = self.dev(index)?.to_string();
        Ok(self
            .handle()?
            .journal()
            .iter()
            .filter(|e| e.rpc == rpc && e.device.as_deref() == Some(dev.as_str()))
            .count())
    }

    fn prepares(&self) -> Vec<PrepareCall> {
        lock(&self.tap.prepares).clone()
    }

    fn commits(&self) -> Vec<CommitCall> {
        lock(&self.tap.commits).clone()
    }
}

async fn prepare(
    p: &AdapterParticipant,
    job: &Job,
    dry_run: bool,
) -> R<Result<PreparedExternal, ExternalTxnError>> {
    guard(p.prepare(job.tx, &job.desired, &job.difference, dry_run)).await
}

/// `prepare` then `commit`, both expected to succeed.
async fn apply(p: &AdapterParticipant, job: &Job) -> R<(PreparedExternal, CommitExternal)> {
    let prepared = prepare(p, job, false).await??;
    let committed = guard(p.commit(job.tx, &prepared)).await??;
    Ok((prepared, committed))
}

fn unexpected<T: std::fmt::Debug>(what: &str, found: T) -> Box<dyn Error> {
    format!("unexpected {what}: {found:?}").into()
}

fn caps_of(atomic: bool, rollback: RollbackStrategy) -> Capabilities {
    Capabilities {
        protocol_version: 1,
        adapter_name: "example".to_owned(),
        adapter_version: "1.0.0".to_owned(),
        atomic_commit: atomic,
        rollback,
        fingerprint: FingerprintKind::None,
        fingerprint_cheap: false,
        notifications: false,
        state_data: false,
        actions: false,
        needs_full_config: false,
        max_changes_per_prepare: 100,
        native_plan_language: "cli".to_owned(),
        settings_schema_json: "{}".to_owned(),
    }
}

// ------------------------------------------------------------------ prepare, commit, abort

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn part_atomic_adapter_prepare_then_commit_applies_the_changes() -> R {
    let fx = fixture(Opts::new()).await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;
    let before = fx.live(0).await?;
    assert_eq!(p.guarantee(), Guarantee::TwoPhase);
    assert_eq!(p.device(), fx.dev(0)?);

    let prepared = prepare(&p, &job, false).await??;
    assert_eq!(&prepared.device, fx.dev(0)?);
    assert!(!prepared.token.is_empty(), "a prepared plan has a token");
    assert!(!prepared.nothing_to_do);
    assert!(!prepared.native_plan.is_empty());
    assert_eq!(
        fx.live(0).await?,
        before,
        "prepare alone does not touch the device"
    );

    let committed = guard(p.commit(job.tx, &prepared)).await??;
    assert_eq!(&committed.device, fx.dev(0)?);
    assert_eq!(
        usize::try_from(committed.steps_applied)?,
        job.difference.changes().len()
    );
    assert_eq!(
        fx.live(0).await?,
        job.value,
        "GetConfig shows the committed change"
    );
    assert_eq!(fx.calls(0, "Prepare")?, 1);
    assert_eq!(fx.calls(0, "Commit")?, 1, "a commit is sent exactly once");
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn part_abort_after_prepare_leaves_the_adapter_config_unchanged() -> R {
    let fx = fixture(Opts::new()).await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;
    let before = fx.live(0).await?;

    let prepared = prepare(&p, &job, false).await??;
    guard(p.abort(job.tx, &prepared)).await??;
    assert_eq!(
        fx.live(0).await?,
        before,
        "abort leaves the device as it was"
    );

    guard(p.abort(job.tx, &prepared)).await??;
    assert_eq!(fx.live(0).await?, before, "a second abort changes nothing");

    match guard(p.commit(job.tx, &prepared)).await? {
        Err(error) => assert_eq!(
            error.effect_on_device(),
            EffectOnDevice::Unchanged,
            "a commit of an aborted plan is refused without effect"
        ),
        Ok(committed) => return Err(unexpected("commit of an aborted plan", committed)),
    }
    assert_eq!(fx.live(0).await?, before);
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn part_commit_failure_of_an_atomic_adapter_reports_effect_unchanged() -> R {
    let faults = vec![fail_point(
        "Commit",
        "REJECTED_BY_DEVICE",
        "UNCHANGED",
        &rnd("refused")?,
    )];
    let fx = fixture(Opts {
        faults,
        ..Opts::new()
    })
    .await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;
    let before = fx.live(0).await?;

    let prepared = prepare(&p, &job, false).await??;
    let error = match guard(p.commit(job.tx, &prepared)).await? {
        Err(error) => error,
        Ok(committed) => return Err(unexpected("successful commit", committed)),
    };
    assert!(
        matches!(error, ExternalTxnError::ExternalCommitFailed { .. }),
        "typed commit failure, got {error:?}"
    );
    assert_eq!(error.effect_on_device(), EffectOnDevice::Unchanged);
    assert_eq!(fx.live(0).await?, before, "the configuration is intact");
    assert_eq!(
        fx.calls(0, "Commit")?,
        1,
        "a failed commit is never replayed"
    );
    Ok(())
}

// ------------------------------------------------------------------ revert

/// Commits two changes on a revertible adapter, reverts, and checks the configuration of before.
async fn revert_round_trip(rollback: &'static str, expected: RollbackStrategy) -> R {
    let fx = fixture(Opts::revertible(rollback)).await?;
    let p = fx.participant(0).await?;
    assert_eq!(p.guarantee(), Guarantee::Revertible(expected));
    let before = fx.live(0).await?;
    let job = fx.three_changes(0)?;

    let (_, committed) = apply(&p, &job).await?;
    assert!(
        !committed.revert_token.is_empty(),
        "a revertible adapter gives a revert token"
    );
    assert_eq!(fx.live(0).await?, job.value);

    guard(p.revert(job.tx, &committed)).await??;
    assert_eq!(
        fx.live(0).await?,
        before,
        "revert restores the previous configuration"
    );
    Ok(())
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn part_revert_native_restores_the_previous_config() -> R {
    revert_round_trip("native", RollbackStrategy::Native).await
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn part_revert_inverse_commands_restores_the_previous_config() -> R {
    revert_round_trip("inverse_commands", RollbackStrategy::InverseCommands).await
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn part_revert_snapshot_restores_the_previous_config() -> R {
    revert_round_trip("snapshot_restore", RollbackStrategy::SnapshotRestore).await
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn part_revert_is_idempotent() -> R {
    let fx = fixture(Opts::revertible("native")).await?;
    let p = fx.participant(0).await?;
    let before = fx.live(0).await?;
    let job = fx.two_changes(0)?;
    let (_, committed) = apply(&p, &job).await?;

    guard(p.revert(job.tx, &committed)).await??;
    assert_eq!(fx.live(0).await?, before);
    guard(p.revert(job.tx, &committed)).await??;
    assert_eq!(
        fx.live(0).await?,
        before,
        "the second revert breaks nothing"
    );
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn part_adapter_without_rollback_is_best_effort_and_refuses_revert() -> R {
    let fx = fixture(Opts::revertible("none")).await?;
    let p = fx.participant(0).await?;
    assert_eq!(p.guarantee(), Guarantee::BestEffort);
    let job = fx.two_changes(0)?;

    let (_, committed) = apply(&p, &job).await?;
    assert_eq!(fx.live(0).await?, job.value);

    match guard(p.revert(job.tx, &committed)).await? {
        Err(ExternalTxnError::RevertUnsupported { device }) => {
            assert_eq!(&device, fx.dev(0)?);
        }
        other => return Err(unexpected("revert result", other)),
    }
    assert_eq!(
        fx.live(0).await?,
        job.value,
        "a refused revert leaves the device as committed"
    );
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01, BRIEF-TRACE-1
#[tokio::test]
async fn part_guarantee_mapping_table() -> R {
    let table = [
        (true, RollbackStrategy::None, Guarantee::BestEffort),
        (true, RollbackStrategy::Native, Guarantee::TwoPhase),
        (true, RollbackStrategy::InverseCommands, Guarantee::TwoPhase),
        (true, RollbackStrategy::SnapshotRestore, Guarantee::TwoPhase),
        (
            false,
            RollbackStrategy::Native,
            Guarantee::Revertible(RollbackStrategy::Native),
        ),
        (
            false,
            RollbackStrategy::InverseCommands,
            Guarantee::Revertible(RollbackStrategy::InverseCommands),
        ),
        (
            false,
            RollbackStrategy::SnapshotRestore,
            Guarantee::Revertible(RollbackStrategy::SnapshotRestore),
        ),
        (false, RollbackStrategy::None, Guarantee::BestEffort),
    ];
    assert_eq!(table.len(), 8, "every combination is listed");
    for (atomic, rollback, expected) in table {
        assert_eq!(
            guarantee_of(&caps_of(atomic, rollback)),
            expected,
            "atomic_commit={atomic} rollback={rollback:?}"
        );
    }
    Ok(())
}

// ------------------------------------------------------------------ faults

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn part_commit_timeout_is_uncertain_and_a_revert_is_attempted() -> R {
    let faults = vec![fail_point("Commit", "TIMEOUT", "UNCERTAIN", &rnd("late")?)];
    let fx = fixture(Opts {
        faults,
        ..Opts::revertible("native")
    })
    .await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;

    let prepared = prepare(&p, &job, false).await??;
    let error = match guard(p.commit(job.tx, &prepared)).await? {
        Err(error) => error,
        Ok(committed) => return Err(unexpected("successful commit", committed)),
    };
    assert!(
        matches!(error, ExternalTxnError::ExternalCommitFailed { .. }),
        "typed commit failure, got {error:?}"
    );
    assert_eq!(
        error.effect_on_device(),
        EffectOnDevice::Uncertain,
        "a commit that timed out may or may not have been applied"
    );

    let journal = fx.handle()?.journal();
    let commit_at = journal
        .iter()
        .rposition(|e| e.rpc == "Commit")
        .ok_or("no Commit in the journal")?;
    assert!(
        journal
            .iter()
            .skip(commit_at + 1)
            .any(|e| e.rpc == "Revert"),
        "a revert is attempted after the uncertain commit"
    );
    assert_eq!(fx.calls(0, "Commit")?, 1, "the commit is never replayed");

    match guard(p.check_in_sync()).await? {
        Ok(false) | Err(ExternalTxnError::ExternalOutOfSync { .. }) => {}
        other => return Err(unexpected("check_in_sync after an uncertain commit", other)),
    }
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn part_adapter_process_crash_between_prepare_and_commit_gives_a_typed_error() -> R {
    let mut fx = fixture(Opts::new()).await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;

    let prepared = prepare(&p, &job, false).await??;
    fx.stop().await;

    match guard(p.commit(job.tx, &prepared)).await? {
        Err(error @ ExternalTxnError::ExternalCommitFailed { .. }) => {
            assert_eq!(
                error.effect_on_device(),
                EffectOnDevice::Unchanged,
                "no commit reached the adapter"
            );
        }
        other => return Err(unexpected("commit after the adapter died", other)),
    }
    // The cleanup calls end with a typed answer too, never a panic or a hang.
    let aborted = guard(p.abort(job.tx, &prepared)).await?;
    assert!(aborted.is_ok() || aborted.is_err());
    let synced = guard(p.check_in_sync()).await?;
    assert!(synced.is_ok() || synced.is_err());
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn part_validation_error_carries_the_sanitized_adapter_message() -> R {
    let marker = rnd("badvalue")?;
    let message = format!("invalid\u{7} leaf {marker}\u{1b}[31m");
    let faults = vec![fail_point("Prepare", "VALIDATION", "UNCHANGED", &message)];
    let fx = fixture(Opts {
        faults,
        ..Opts::new()
    })
    .await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;
    let before = fx.live(0).await?;

    let error = match prepare(&p, &job, false).await? {
        Err(error) => error,
        Ok(prepared) => return Err(unexpected("successful prepare", prepared)),
    };
    match &error {
        ExternalTxnError::ExternalPrepareFailed { device, reason } => {
            assert_eq!(device, fx.dev(0)?);
            assert!(
                reason.contains(&marker),
                "the adapter message is carried: {reason:?}"
            );
            assert!(
                !reason.chars().any(|c| c.is_control() && c != '\t'),
                "control characters are removed: {reason:?}"
            );
        }
        other => return Err(unexpected("prepare error", other)),
    }
    assert!(
        !error
            .to_string()
            .chars()
            .any(|c| c.is_control() && c != '\t'),
        "the displayed error is clean"
    );
    assert_eq!(error.effect_on_device(), EffectOnDevice::Unchanged);
    assert_eq!(fx.live(0).await?, before);
    Ok(())
}

// ------------------------------------------------------------------ what is sent and shown

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn part_changes_sent_to_the_adapter_are_exactly_the_plan_changes() -> R {
    let fx = fixture(Opts::new()).await?;
    let p = fx.participant(0).await?;
    let job = fx.three_changes(0)?;
    assert_eq!(job.difference.changes().len(), 3);

    let dry = prepare(&p, &job, true).await??;
    let (prepared, _) = apply(&p, &job).await?;
    assert_eq!(
        dry.native_plan, prepared.native_plan,
        "the dry-run plan is the plan that is committed"
    );

    let calls = fx.prepares();
    assert_eq!(calls.len(), 2, "one dry-run and one real prepare");
    assert_eq!(
        calls.iter().map(|c| c.dry_run).collect::<Vec<_>>(),
        vec![true, false]
    );
    let tx = job.tx.to_string();
    for call in &calls {
        assert_eq!(call.transaction_id, tx);
        assert_eq!(
            call.changes.len(),
            job.difference.changes().len(),
            "as many changes as the NOS difference"
        );
        for (index, (sent, planned)) in call
            .changes
            .iter()
            .zip(job.difference.changes())
            .enumerate()
        {
            assert_eq!(
                sent.path,
                planned.path.to_string(),
                "path of change {index}"
            );
            assert_eq!(sent.order, u32::try_from(index)?, "order of change {index}");
            match &planned.kind {
                ChangeKind::Created { .. } => assert_eq!(sent.op, ChangeOp::Create),
                ChangeKind::ModifiedValue { .. } => assert_eq!(sent.op, ChangeOp::Replace),
                ChangeKind::Deleted { .. } => {
                    assert_eq!(sent.op, ChangeOp::Delete);
                    assert!(sent.value_json.is_empty(), "no value for a deletion");
                }
                other => return Err(unexpected("kind of change", other)),
            }
            if sent.op != ChangeOp::Delete {
                let sent_value: Value = serde_json::from_str(&sent.value_json)?;
                assert_eq!(
                    Some(&sent_value),
                    value_at(&job.value, &sent.path),
                    "value of change {index}"
                );
            }
        }
    }
    assert_eq!(
        calls.first().map(|c| &c.changes),
        calls.get(1).map(|c| &c.changes),
        "dry-run and real prepare send the same changes"
    );
    let commits = fx.commits();
    assert_eq!(commits.len(), 1);
    assert_eq!(
        commits.first().map(|c| c.transaction_id.as_str()),
        Some(tx.as_str())
    );
    assert_eq!(
        commits.first().map(|c| c.token.as_str()),
        Some(prepared.token.as_str()),
        "the commit uses the token of the prepare"
    );
    Ok(())
}

// exigence: BRIEF-SEC-5, BRIEF-SIG-1
#[tokio::test]
async fn part_native_plan_text_is_returned_for_display_and_sensitive_steps_are_masked() -> R {
    let secret = format!("set key {}", random_hex(8)?);
    let fx = fixture(Opts {
        extra_step: Some(NativeStep {
            text: secret.clone(),
            sensitive: true,
        }),
        ..Opts::new()
    })
    .await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;
    let before = fx.live(0).await?;

    let dry = prepare(&p, &job, true).await??;
    assert_eq!(fx.live(0).await?, before, "a dry-run has no effect");
    assert_eq!(fx.calls(0, "Commit")?, 0);

    let prepared = prepare(&p, &job, false).await??;
    assert_eq!(
        dry.native_plan, prepared.native_plan,
        "the plan shown by the dry-run is the plan prepared"
    );
    let steps = &prepared.native_plan;
    assert_eq!(
        steps.len(),
        job.difference.changes().len() + 1,
        "one native step per change, then the adapter's extra step"
    );
    for (step, planned) in steps.iter().zip(job.difference.changes()) {
        assert!(!step.sensitive);
        assert_eq!(step.display_text(), step.text);
        assert!(
            step.text.contains(&planned.path.to_string()),
            "the step {:?} is about {}",
            step.text,
            planned.path
        );
    }
    let last = steps.last().ok_or("no native step")?;
    assert!(last.sensitive, "the sensitive flag is kept");
    assert_eq!(last.text, secret, "what is sent is never masked");
    assert_eq!(last.display_text(), "***", "what is displayed is masked");
    let shown = format!("{prepared:?} {steps:?}");
    assert!(
        !shown.contains(&secret),
        "the secret never reaches a Debug output: {shown}"
    );

    let committed = guard(p.commit(job.tx, &prepared)).await??;
    assert!(!format!("{committed:?}").contains(&secret));
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn part_needs_full_config_adapter_receives_desired_config_json() -> R {
    let full = fixture(Opts {
        needs_full: true,
        ..Opts::new()
    })
    .await?;
    let p = full.participant(0).await?;
    let job = full.three_changes(0)?;
    prepare(&p, &job, false).await??;
    let calls = full.prepares();
    let json_text = calls
        .first()
        .and_then(|c| c.desired_config_json.as_deref())
        .ok_or("an adapter that needs the full configuration gets desired_config_json")?;
    let sent: Value = serde_json::from_str(json_text)?;
    assert_eq!(sent, job.value, "the whole desired configuration is sent");

    let partial = fixture(Opts::new()).await?;
    let p = partial.participant(0).await?;
    let job = partial.three_changes(0)?;
    prepare(&p, &job, false).await??;
    let calls = partial.prepares();
    assert_eq!(calls.len(), 1);
    match calls.first().and_then(|c| c.desired_config_json.as_deref()) {
        None => {}
        Some(text) => assert!(
            text.trim().is_empty(),
            "an adapter that does not need it gets nothing, got {text:?}"
        ),
    }
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn part_max_changes_per_prepare_is_enforced_before_sending() -> R {
    let fx = fixture(Opts {
        max_changes: 2,
        ..Opts::new()
    })
    .await?;
    let p = fx.participant(0).await?;
    let too_many = fx.three_changes(0)?;
    assert_eq!(too_many.difference.changes().len(), 3);

    for dry_run in [false, true] {
        match prepare(&p, &too_many, dry_run).await? {
            Err(error @ ExternalTxnError::ExternalPrepareFailed { .. }) => {
                assert_eq!(error.effect_on_device(), EffectOnDevice::Unchanged);
            }
            other => return Err(unexpected("prepare over the limit", other)),
        }
    }
    assert!(fx.prepares().is_empty(), "nothing reached the backend");
    assert_eq!(fx.calls(0, "Prepare")?, 0, "nothing reached the adapter");

    let at_limit = fx.two_changes(0)?;
    prepare(&p, &at_limit, false).await??;
    assert_eq!(fx.calls(0, "Prepare")?, 1, "the limit itself is accepted");
    Ok(())
}

// ------------------------------------------------------------------ credentials and connection

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn part_credentials_are_resolved_from_environment_names_at_connect_only() -> R {
    let fx = fixture(Opts {
        devices: 2,
        ..Opts::revertible("native")
    })
    .await?;
    let p = fx.participant(0).await?;
    assert!(
        fx.creds.lookups().is_empty(),
        "no variable is read when the participant is built"
    );
    assert_eq!(fx.calls(0, "Connect")?, 0);

    let job = fx.two_changes(0)?;
    let prepared = prepare(&p, &job, false).await??;
    let mut read = fx.creds.lookups();
    read.sort();
    let mut expected = vec![fx.creds.user_var.clone(), fx.creds.pass_var.clone()];
    expected.sort();
    assert_eq!(read, expected, "each variable is read once, at connect");
    assert_eq!(fx.calls(0, "Connect")?, 1);
    let journal = fx.handle()?.journal();
    let connect = journal
        .iter()
        .find(|e| e.rpc == "Connect")
        .ok_or("no Connect in the journal")?;
    assert_eq!(
        connect.args.get("username"),
        Some(&json!(fx.creds.user)),
        "the resolved user name reached the adapter"
    );
    assert_eq!(connect.args.get("secret_keys"), Some(&json!(["password"])));

    let committed = guard(p.commit(job.tx, &prepared)).await??;
    guard(p.revert(job.tx, &committed)).await??;
    assert_eq!(
        fx.creds.lookups().len(),
        2,
        "no variable is read after the connection"
    );
    let shown = format!("{prepared:?} {committed:?}");
    assert!(
        !shown.contains(&fx.creds.pass),
        "no secret in a Debug output"
    );

    // A missing variable is an error that names it, before anything is sent.
    let missing = Creds::new(false)?;
    let q = fx.participant_with(1, &missing).await?;
    let other = fx.two_changes(1)?;
    match prepare(&q, &other, false).await? {
        Err(ExternalTxnError::ExternalPrepareFailed { device, reason }) => {
            assert_eq!(&device, fx.dev(1)?);
            assert!(
                reason.contains(&missing.pass_var),
                "the error names the variable: {reason:?}"
            );
            assert!(
                !reason.contains(&missing.user),
                "the error holds no resolved value: {reason:?}"
            );
        }
        other => return Err(unexpected("prepare without the password variable", other)),
    }
    assert_eq!(
        fx.calls(1, "Connect")?,
        0,
        "no connection with missing credentials"
    );
    assert_eq!(fx.calls(1, "Prepare")?, 0);
    Ok(())
}

// exigence: NSO-DEVICE-CONNECT-05
#[tokio::test]
async fn part_connection_is_reused_between_prepare_and_commit() -> R {
    let fx = fixture(Opts::new()).await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;

    let (_, committed) = apply(&p, &job).await?;
    assert!(!committed.revert_token.is_empty());
    assert_eq!(
        fx.calls(0, "Connect")?,
        1,
        "one Connect serves prepare and commit"
    );
    assert_eq!(
        fx.calls(0, "Disconnect")?,
        0,
        "the session stays open during the transaction"
    );
    assert_eq!(
        fx.creds.lookups().len(),
        2,
        "credentials were resolved once"
    );
    Ok(())
}

// ------------------------------------------------------------------ synchronization

// exigence: NSO-DEVICE-CHECKSYNC-01
#[tokio::test]
async fn part_check_in_sync_uses_the_fingerprint_when_the_adapter_has_one() -> R {
    let fx = fixture(Opts::new()).await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;
    let (_, committed) = apply(&p, &job).await?;

    let live_fingerprint = guard(fx.observer.fingerprint(fx.dev(0)?.as_str())).await??;
    assert_eq!(
        committed.fingerprint.as_deref(),
        Some(live_fingerprint.value.as_str()),
        "the commit returns the fingerprint of the new configuration"
    );
    let committed_config = fx.live(0).await?;

    let reads = fx.calls(0, "GetConfig")?;
    let fingerprints = fx.calls(0, "Fingerprint")?;
    assert!(guard(p.check_in_sync()).await??, "in sync after the commit");
    assert!(
        fx.calls(0, "Fingerprint")? > fingerprints,
        "the fingerprint is read from the adapter"
    );
    assert_eq!(
        fx.calls(0, "GetConfig")?,
        reads,
        "the configuration itself is not read"
    );

    fx.handle()?
        .change_out_of_band(fx.dev(0)?.as_str(), cfg(&rnd("drift")?, None, None))?;
    assert!(
        !guard(p.check_in_sync()).await??,
        "a changed fingerprint is out of sync"
    );

    fx.handle()?
        .change_out_of_band(fx.dev(0)?.as_str(), committed_config)?;
    assert!(
        guard(p.check_in_sync()).await??,
        "the memorized fingerprint is the reference, not the previous answer"
    );
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-07
#[tokio::test]
async fn part_check_in_sync_falls_back_to_a_config_comparison_without_fingerprint() -> R {
    let fx = fixture(Opts {
        fingerprint: "none",
        ..Opts::new()
    })
    .await?;
    let p = fx.participant(0).await?;
    let job = fx.two_changes(0)?;
    let (_, committed) = apply(&p, &job).await?;
    assert_eq!(committed.fingerprint, None, "no fingerprint to memorize");
    let committed_config = fx.live(0).await?;

    let reads = fx.calls(0, "GetConfig")?;
    assert!(guard(p.check_in_sync()).await??, "in sync after the commit");
    assert!(
        fx.calls(0, "GetConfig")? > reads,
        "the configuration is read back"
    );
    assert_eq!(
        fx.calls(0, "Fingerprint")?,
        0,
        "an adapter without fingerprint is never asked for one"
    );

    fx.handle()?
        .change_out_of_band(fx.dev(0)?.as_str(), cfg(&rnd("drift")?, None, None))?;
    assert!(
        !guard(p.check_in_sync()).await??,
        "a different configuration is out of sync"
    );

    fx.handle()?
        .change_out_of_band(fx.dev(0)?.as_str(), committed_config)?;
    assert!(
        guard(p.check_in_sync()).await??,
        "the copy is the reference: the same configuration is in sync again"
    );
    Ok(())
}
