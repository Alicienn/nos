//! Shared assembly of the J11 end-to-end tests (WP1129): a NETCONF router (the J2 simulator of
//! `nos-testkit`), devices managed through adapters (`AdapterRegistry` over a real
//! `AdapterSupervisor`), one temporary store, an inventory, and a `TransactionContext` that holds a
//! `ParticipantRegistry`.
//!
//! Conventions:
//!
//! - every identifier, credential and value is random per run; the credentials of the simulators are
//!   read from the environment by the code under test, so a test that needs them re-runs its own
//!   binary (`--exact`) with the variables set by `Command::env` (edition 2024 forbids `set_var`);
//! - waits are on events (a journal entry, a status), never on a measured duration; the only delays are
//!   wide guards that turn a hang into a failure;
//! - the participants handed to the transaction are wrapped by [`Tap`], which records every call in a
//!   shared [`Journal`] and can run a hook before or after the real preparation.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::error::Error;
use std::future::Future;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::Duration;

use nos_adapter::backend::{AdapterBackend, ConnectionTarget};
use nos_adapter::credentials::CredentialRefs;
use nos_adapter::events::{AlarmSink, EventSink, ResyncSink};
use nos_adapter::mock::MockScript;
use nos_adapter::package::AdapterCatalog;
use nos_adapter::registry::AdapterRegistry;
use nos_adapter::supervisor::{AdapterSupervisor, SupervisorConfig};
use nos_adapter::sync::{CheckSyncStatus, check_sync, sync_from};
use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, ExchangeObserver, NetconfConnector,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::codec_json::{JsonDecodingContext, JsonDecodingOptions, decoder_json};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::{Difference, diff};
use nos_data::tree::DataTree;
use nos_devices::alarms::AlarmSeverity;
use nos_devices::inventory::{CredentialsSource, Device, Inventory};
use nos_devices::sync::sync_from as sync_from_netconf;
use nos_store::engine::{CommitNumber, ConfigStored, DeviceId, NewCommit, Store, Timestamp};
use nos_store::history_log::{CommitSummary, LogFilter};
use nos_testkit::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, Direction, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NS_NETCONF_BASE, NodeXml, TagError};
use nos_txn::errors::{ExternalTxnError, TxnError};
use nos_txn::locks::LockManager;
use nos_txn::participant::{
    CommitExternal, ExternalParticipant, Guarantee, InMemoryParticipantRegistry, ParticipantFuture,
    ParticipantRegistry, PreparedExternal,
};
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{
    Clock, DeviceProvider, OptionsTransaction, PlanTransaction, Transaction, TransactionContext,
    TransactionReport, TransactionResult,
};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use serde_json::Value;
use tokio::sync::Notify;
use tracing_subscriber::layer::SubscriberExt;

pub type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
pub const GUARD: Duration = Duration::from_secs(60);

pub const NS: &str = "urn:nos:wp1129";
pub const MODULE_NAME: &str = "nos-wp1129";
pub const VAR_USER: &str = "NOS_WP1129_USER";
pub const VAR_PASSWORD: &str = "NOS_WP1129_PASSWORD";
pub const VAR_CHILD: &str = "NOS_WP1129_CHILD";
pub const NETCONF_PROFILE: &str = "p-candidate-valide";
pub const ADAPTER_PROFILE: &str = "p-adapter";
const DEPARTURE_MS: u64 = 1_700_000_000_000;
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp1129}conf/{urn:nos:wp1129}interface\n    keys: [nom]\n";
const ADAPTER_CAPABILITIES: [&str; 6] = [
    "urn:ietf:params:netconf:base:1.0",
    "urn:ietf:params:netconf:base:1.1",
    "urn:ietf:params:netconf:capability:candidate:1.0",
    "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
    "urn:ietf:params:netconf:capability:validate:1.1",
    "urn:ietf:params:netconf:capability:writable-running:1.0",
];

/// YANG model of the NETCONF router.
pub const MODULE_YANG: &str = r#"module nos-wp1129 {
  yang-version 1.1;
  namespace "urn:nos:wp1129";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint32; }
    }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// General helpers
// ---------------------------------------------------------------------------------------

/// `n` random bytes rendered in lowercase hexadecimal (system random source).
pub fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// `prefix-` followed by eight random hexadecimal digits.
pub fn rnd(prefix: &str) -> R<String> {
    Ok(format!("{prefix}-{}", random_hex(4)?))
}

/// Device name whose order among other names is given by `prefix`.
pub fn device_name(prefix: &str) -> R<String> {
    Ok(format!("{prefix}{}", random_hex(5)?))
}

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Awaits `future` with the wide guard delay.
pub async fn guard<F: Future>(future: F) -> R<F::Output> {
    tokio::time::timeout(GUARD, future)
        .await
        .map_err(|_| "guard delay elapsed: the awaited event never happened".into())
}

/// Temporary directory (mode 0700, short path), removed on drop.
pub struct TestDir(PathBuf);

impl TestDir {
    pub fn new() -> R<Self> {
        let path = std::env::temp_dir().join(format!("nm{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Credentials given to the simulators and read by the code under test from the environment.
#[derive(Clone)]
pub struct Ids {
    pub user: String,
    pub password: String,
}

/// Re-runs the test binary with the credential variables (see the module notes). In the child:
/// returns the credentials. In the parent: runs the child, checks it passed, returns `None`.
pub fn parent_or_child(test: &str) -> R<Option<Ids>> {
    if std::env::var(VAR_CHILD).as_deref() == Ok(test) {
        return Ok(Some(Ids {
            user: std::env::var(VAR_USER)?,
            password: std::env::var(VAR_PASSWORD)?,
        }));
    }
    let output = Command::new(std::env::current_exe()?)
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(VAR_CHILD, test)
        .env(VAR_USER, rnd("u")?)
        .env(VAR_PASSWORD, rnd("pw")?)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !(output.status.success() && stdout.contains("1 passed")) {
        return Err(format!("the child test {test} failed:\n{stdout}\n{stderr}").into());
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        lock(&self.0).extend_from_slice(buf);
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

fn log_buffer() -> &'static LogBuf {
    static BUFFER: OnceLock<LogBuf> = OnceLock::new();
    BUFFER.get_or_init(LogBuf::default)
}

/// Installs the global subscriber that records every event of the NOS crates (once per binary).
pub fn init_logs() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let mut targets = tracing_subscriber::filter::Targets::new();
        for target in [
            "nos_adapter",
            "nos_txn",
            "nos_connect",
            "nos_devices",
            "nos_store",
        ] {
            targets = targets.with_target(target, tracing::Level::TRACE);
        }
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(log_buffer().clone())
                    .with_ansi(false),
            )
            .with(targets);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

/// Everything logged since [`init_logs`].
pub fn logs() -> String {
    String::from_utf8_lossy(&lock(&log_buffer().0)).into_owned()
}

// ---------------------------------------------------------------------------------------
// Data of the NETCONF router
// ---------------------------------------------------------------------------------------

fn element(name: &str) -> NodeXml {
    NodeXml::element(Some(NS), name)
}

fn interface(name: &str, description: &str, mtu: u32) -> NodeXml {
    element("interface")
        .with_child(element("nom").with_text(name))
        .with_child(element("description").with_text(description))
        .with_child(element("mtu").with_text(&mtu.to_string()))
}

fn data(children: Vec<NodeXml>) -> NodeXml {
    let mut d = NodeXml::element(Some(NS_NETCONF_BASE), "data");
    for e in children {
        d = d.with_child(e);
    }
    d
}

/// Configuration of the router at the start of every test.
pub fn config_departure() -> NodeXml {
    config_of("ancienne")
}

/// Configuration of the router whose `eth0` has the given description.
pub fn config_of(description: &str) -> NodeXml {
    let conf = element("conf")
        .with_child(element("nom").with_text("routeur"))
        .with_child(interface("eth0", description, 1500))
        .with_child(interface("eth1", "fibre", 1500));
    data(vec![conf])
}

/// Compiles a YANG module given as text.
pub fn compile(text: &str) -> R<Arc<YangContext>> {
    let builder = ContextBuilder::new().add_module_text(text, FormatSource::Yang)?;
    Ok(Arc::new(builder.compile()?))
}

/// Tree of the NETCONF `<data>` element in the router schema.
pub fn netconf_tree(schema: &Arc<YangContext>, root: &NodeXml) -> R<DataTree> {
    let xml: String = root
        .children
        .iter()
        .filter(|e| e.name == "conf" && e.namespace_names.as_deref() == Some(NS))
        .map(|e| e.serialize())
        .collect();
    if xml.is_empty() {
        return Ok(DataTree::new(Arc::clone(schema)));
    }
    Ok(decoder_xml(
        schema,
        xml.as_bytes(),
        &DecodingOptions::default(),
    )?)
}

/// Tree of an RFC 7951 document.
pub fn json_tree(schema: &Arc<YangContext>, value: &Value) -> R<DataTree> {
    Ok(decoder_json(
        schema,
        value.to_string().as_bytes(),
        &JsonDecodingContext::Data,
        &JsonDecodingOptions::default(),
    )?)
}

/// `true` when the two trees have no difference.
pub fn same(a: &DataTree, b: &DataTree) -> R<bool> {
    Ok(diff(a, b)?.is_empty())
}

// ---------------------------------------------------------------------------------------
// Clock, device provider, connector
// ---------------------------------------------------------------------------------------

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.fetch_add(1000, Ordering::SeqCst))
    }
}

/// Models and settings per device, from the profile and the stored capabilities (no connection).
struct BenchProvider {
    netconf_schema: Arc<YangContext>,
    schemas: Mutex<BTreeMap<String, Arc<YangContext>>>,
    profiles: BTreeMap<String, DeviceProfile>,
}

impl DeviceProvider for BenchProvider {
    fn schema(&self, device: &Device) -> Result<Arc<YangContext>, TxnError> {
        Ok(lock(&self.schemas)
            .get(device.id.as_str())
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.netconf_schema)))
    }

    fn settings(&self, device: &Device) -> Result<EffectiveSettings, TxnError> {
        let profile = self.profiles.get(&device.profile);
        let capabilities = Capabilities::from_uris(&device.capabilities);
        match (profile, capabilities) {
            (Some(p), Ok(c)) => {
                p.effective_settings(&c)
                    .map_err(|_| TxnError::DeviceNotSynchronized {
                        device: device.id.clone(),
                    })
            }
            _ => Err(TxnError::DeviceNotSynchronized {
                device: device.id.clone(),
            }),
        }
    }
}

type Condition = Arc<dyn Fn() -> bool + Send + Sync>;

/// Holds a connection until a condition becomes true (polled).
async fn wait_condition(condition: &Condition) {
    for _ in 0..30_000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

pub struct BenchConnector {
    by_port: BTreeMap<u16, NetconfConnector>,
    openings: AtomicUsize,
    retained: Mutex<BTreeMap<u16, Condition>>,
}

impl Connector for BenchConnector {
    type Session = ClientNetconf;

    async fn open(
        &self,
        target: &SshTarget,
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<ClientNetconf, ConnectionError> {
        self.openings.fetch_add(1, Ordering::SeqCst);
        let kept = lock(&self.retained).get(&target.port).cloned();
        if let Some(condition) = kept {
            wait_condition(&condition).await;
        }
        match self.by_port.get(&target.port) {
            Some(connector) => connector.open(target, observer).await,
            None => Err(ConnectionError::Network {
                host: target.host.clone(),
                message: "no NETCONF device on this port (test)".to_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Journal of the participant calls, and the recording wrapper
// ---------------------------------------------------------------------------------------

/// One call made by the transaction engine to a participant.
#[derive(Clone, Debug)]
pub struct Event {
    pub device: String,
    /// `check_sync`, `dry_prepare`, `prepare`, `commit`, `abort`, `revert`, `read_config` or
    /// `read_fingerprint`.
    pub kind: &'static str,
}

pub struct Journal {
    events: Mutex<Vec<Event>>,
    notification: Notify,
}

impl Journal {
    fn new_value() -> Journal {
        Journal {
            events: Mutex::new(Vec::new()),
            notification: Notify::new(),
        }
    }

    fn push(&self, device: &str, kind: &'static str) {
        lock(&self.events).push(Event {
            device: device.to_owned(),
            kind,
        });
        self.notification.notify_waiters();
    }

    pub fn all(&self) -> Vec<Event> {
        lock(&self.events).clone()
    }

    /// Waits until the predicate holds on the events (event driven).
    pub async fn wait_for<F: Fn(&[Event]) -> bool>(&self, condition: F) {
        loop {
            let notified = self.notification.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if condition(&self.all()) {
                return;
            }
            notified.await;
        }
    }

    /// Kinds of calls of a device in order, without check-sync and dry-run preparations.
    pub fn flow(&self, device: &str) -> Vec<&'static str> {
        self.all()
            .iter()
            .filter(|e| e.device == device)
            .map(|e| e.kind)
            .filter(|k| {
                !matches!(
                    *k,
                    "check_sync" | "dry_prepare" | "read_config" | "read_fingerprint"
                )
            })
            .collect()
    }

    /// Number of calls of a kind for a device.
    pub fn count(&self, device: &str, kind: &str) -> usize {
        self.all()
            .iter()
            .filter(|e| e.device == device && e.kind == kind)
            .count()
    }

    /// `true` when any device received a call of one of the kinds.
    pub fn any_of(&self, kinds: &[&str]) -> bool {
        self.all().iter().any(|e| kinds.contains(&e.kind))
    }
}

pub type HookFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
/// Asynchronous action run around the real preparation of a participant.
pub type Hook = Arc<dyn Fn() -> HookFuture + Send + Sync>;

/// Participant wrapper: records every call and can run hooks around the real preparation.
pub struct Tap {
    inner: Arc<dyn ExternalParticipant>,
    device: DeviceId,
    journal: Arc<Journal>,
    before_prepare: Mutex<Option<Hook>>,
    after_prepare: Mutex<Option<Hook>>,
    committed_plans: Mutex<Vec<Vec<String>>>,
    prepared_plans: Mutex<Vec<Vec<String>>>,
}

impl Tap {
    fn new(inner: Arc<dyn ExternalParticipant>, journal: Arc<Journal>) -> Tap {
        Tap {
            device: inner.device().clone(),
            inner,
            journal,
            before_prepare: Mutex::new(None),
            after_prepare: Mutex::new(None),
            committed_plans: Mutex::new(Vec::new()),
            prepared_plans: Mutex::new(Vec::new()),
        }
    }

    /// Hook run when the real preparation starts, before the adapter is called.
    pub fn set_before_prepare(&self, hook: Hook) {
        *lock(&self.before_prepare) = Some(hook);
    }

    /// Hook run once the real preparation succeeded, before the engine goes on.
    pub fn set_after_prepare(&self, hook: Hook) {
        *lock(&self.after_prepare) = Some(hook);
    }

    /// Native steps (as displayed) handed to every `commit`, in order.
    pub fn committed_plans(&self) -> Vec<Vec<String>> {
        lock(&self.committed_plans).clone()
    }
}

impl ExternalParticipant for Tap {
    fn device(&self) -> &DeviceId {
        &self.device
    }

    fn guarantee(&self) -> Guarantee {
        self.inner.guarantee()
    }

    fn check_in_sync(&self) -> ParticipantFuture<'_, Result<bool, ExternalTxnError>> {
        Box::pin(async move {
            self.journal.push(self.device.as_str(), "check_sync");
            self.inner.check_in_sync().await
        })
    }

    fn prepare<'a>(
        &'a self,
        tx_id: IdTransaction,
        desired: &'a DataTree,
        diff: &'a Difference,
        dry_run: bool,
    ) -> ParticipantFuture<'a, Result<PreparedExternal, ExternalTxnError>> {
        Box::pin(async move {
            let kind = if dry_run { "dry_prepare" } else { "prepare" };
            self.journal.push(self.device.as_str(), kind);
            if !dry_run {
                let hook = lock(&self.before_prepare).clone();
                if let Some(hook) = hook {
                    hook().await;
                }
            }
            let prepared = self.inner.prepare(tx_id, desired, diff, dry_run).await?;
            if !dry_run {
                lock(&self.prepared_plans).push(
                    prepared
                        .native_plan
                        .iter()
                        .map(|s| s.display_text().to_owned())
                        .collect(),
                );
                let hook = lock(&self.after_prepare).clone();
                if let Some(hook) = hook {
                    hook().await;
                }
            }
            Ok(prepared)
        })
    }

    fn commit<'a>(
        &'a self,
        tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<CommitExternal, ExternalTxnError>> {
        Box::pin(async move {
            self.journal.push(self.device.as_str(), "commit");
            lock(&self.committed_plans).push(
                prepared
                    .native_plan
                    .iter()
                    .map(|s| s.display_text().to_owned())
                    .collect(),
            );
            self.inner.commit(tx_id, prepared).await
        })
    }

    fn abort<'a>(
        &'a self,
        tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        Box::pin(async move {
            self.journal.push(self.device.as_str(), "abort");
            self.inner.abort(tx_id, prepared).await
        })
    }

    fn revert<'a>(
        &'a self,
        tx_id: IdTransaction,
        committed: &'a CommitExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        Box::pin(async move {
            self.journal.push(self.device.as_str(), "revert");
            self.inner.revert(tx_id, committed).await
        })
    }

    fn read_config<'a>(
        &'a self,
        schema: &'a Arc<YangContext>,
    ) -> ParticipantFuture<'a, Result<Option<DataTree>, ExternalTxnError>> {
        Box::pin(async move {
            self.journal.push(self.device.as_str(), "read_config");
            self.inner.read_config(schema).await
        })
    }

    fn read_fingerprint(&self) -> ParticipantFuture<'_, Result<Option<String>, ExternalTxnError>> {
        Box::pin(async move {
            self.journal.push(self.device.as_str(), "read_fingerprint");
            self.inner.read_fingerprint().await
        })
    }
}

// ---------------------------------------------------------------------------------------
// Adapter packages
// ---------------------------------------------------------------------------------------

/// How an adapter package runs.
pub enum Runtime {
    /// In-process adapter of NOS: `cli`, `tl1` or `restconf`.
    Builtin(&'static str),
    /// The scripted `nos-mock-adapter` binary.
    Mock(Box<MockScript>),
    /// An executable file (for example a Python launcher) started with the interpreter found on `PATH`.
    Launcher(PathBuf),
}

/// One adapter package written in the catalog.
pub struct PackageSpec {
    pub name: String,
    pub runtime: Runtime,
    /// `(file name, text)` of the YANG modules of the package.
    pub yang: Vec<(String, String)>,
    /// `(relative path, text)` of other files (declarations, mappings).
    pub files: Vec<(String, String)>,
}

fn find_in_path(program: &str) -> R<PathBuf> {
    let path = std::env::var("PATH")?;
    path.split(':')
        .map(|dir| Path::new(dir).join(program))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| format!("{program} not found on PATH").into())
}

/// The directory of the adapter packages and of the supervisor state of one test.
pub struct AdapterDir {
    dir: TestDir,
    /// Restart delays of a few milliseconds (for the tests of a crashing adapter).
    pub fast_restarts: bool,
}

impl AdapterDir {
    pub fn new() -> R<Self> {
        let dir = TestDir::new()?;
        std::fs::create_dir(dir.path().join("state"))?;
        std::fs::create_dir(dir.path().join("packages"))?;
        Ok(Self {
            dir,
            fast_restarts: false,
        })
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn package_dir(&self, name: &str) -> PathBuf {
        self.dir.path().join("packages").join(name)
    }

    /// Writes the package on disk (manifest, executable, `yang/`, README, other files).
    pub fn write_package(&self, spec: &PackageSpec) -> R {
        let dir = self.package_dir(&spec.name);
        std::fs::create_dir_all(dir.join("yang"))?;
        std::fs::create_dir_all(dir.join("bin"))?;
        for (name, text) in &spec.yang {
            std::fs::write(dir.join("yang").join(name), text)?;
        }
        std::fs::write(dir.join("README.md"), format!("# {}\n", spec.name))?;
        for (name, text) in &spec.files {
            let target = dir.join(name);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(target, text)?;
        }
        let runtime = match &spec.runtime {
            Runtime::Builtin(kind) => format!("  type: builtin\n  kind: {kind}\n"),
            Runtime::Mock(script) => {
                let script_path = dir.join("script.json");
                std::fs::write(&script_path, serde_json::to_string(script)?)?;
                let executable = dir.join("bin").join("adapter");
                let binary = Path::new(env!("CARGO_BIN_EXE_nos-mock-adapter"));
                if std::fs::hard_link(binary, &executable).is_err() {
                    std::fs::copy(binary, &executable)?;
                }
                let args = serde_json::to_string(&["--script", &script_path.to_string_lossy()])?;
                format!("  type: process\n  executable: bin/adapter\n  args: {args}\n")
            }
            Runtime::Launcher(launcher) => {
                let python = find_in_path("python3")?;
                let executable = dir.join("bin").join("adapter");
                std::fs::write(
                    &executable,
                    format!(
                        "#!/bin/sh\nexec '{}' '{}'\n",
                        python.display(),
                        launcher.display()
                    ),
                )?;
                std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755))?;
                "  type: process\n  executable: bin/adapter\n".to_owned()
            }
        };
        std::fs::write(
            dir.join("adapter.yaml"),
            format!(
                "name: {}\nversion: 0.1.0\nprotocol: nos.adapter.v1\nruntime:\n{runtime}yang_dir: yang\n",
                spec.name
            ),
        )?;
        Ok(())
    }

    async fn start(self, store: Arc<Store>) -> R<Adapters> {
        let catalog = AdapterCatalog::scan(&self.dir.path().join("packages"))?;
        let mut config = SupervisorConfig {
            state_directory: self.dir.path().join("state"),
            health_interval: Duration::from_secs(3600),
            stop_timeout: Duration::from_millis(500),
            ..SupervisorConfig::default()
        };
        if self.fast_restarts {
            config.restart_initial = Duration::from_millis(5);
            config.restart_max = Duration::from_millis(20);
        }
        let supervisor = Arc::new(guard(AdapterSupervisor::start(catalog, config)).await??);
        Ok(Adapters {
            registry: Arc::new(AdapterRegistry::new(Arc::clone(&supervisor), store)),
            supervisor,
            _dir: self.dir,
        })
    }
}

/// The running adapters of a bench.
pub struct Adapters {
    pub registry: Arc<AdapterRegistry>,
    pub supervisor: Arc<AdapterSupervisor>,
    _dir: TestDir,
}

/// A device managed through an adapter.
#[derive(Clone)]
pub struct AdapterDevice {
    pub name: String,
    pub package: String,
    pub schema: Arc<YangContext>,
    pub address: String,
    pub port: u16,
    pub settings: Value,
    pub host_fingerprint: Option<String>,
    /// `(secret name, environment variable)`; empty: the secret `password` read from the
    /// password variable of the test.
    pub secrets: Vec<(String, String)>,
}

// ---------------------------------------------------------------------------------------
// NETCONF simulators and the bench
// ---------------------------------------------------------------------------------------

fn profile_yaml(name: &str) -> String {
    format!(
        "name: {name}\nbrand: test\nmodel: simulateur\nfamily: test\nsupport_level: simulateur\n\
         recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  departure: [\"{MODULE_NAME}\"]\n\
         target_datastore: candidate\nacquire_lock: true\nvalidate_before_commit: true\n\
         read_filters:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         timeouts:\n  connection_s: 10\n  response_s: 30\n"
    )
}

/// A NETCONF simulated device (candidate, confirmed commit 1.1, validate).
pub struct NetconfSpec {
    pub name: String,
    outages: Vec<Failure>,
}

impl NetconfSpec {
    pub fn new(name: &str) -> NetconfSpec {
        NetconfSpec {
            name: name.to_owned(),
            outages: Vec::new(),
        }
    }

    /// The router refuses `edit-config` once (`validate` stage of the transaction).
    pub fn rejecting_edit_config(mut self) -> NetconfSpec {
        self.outages = vec![Failure {
            trigger: Trigger::Operation("edit-config".to_owned()),
            effect: Effect::RpcError {
                tag: TagError::InvalidValue,
                message: "refused for the test".to_owned(),
            },
            repetition: Repetition::Once,
        }];
        self
    }
}

async fn start_sim(ids: &Ids, spec: &NetconfSpec) -> R<SimulatorHandle> {
    let mut cfg = ConfigSimulator::new_j2(
        &format!("sim-{}", spec.name),
        AuthSim::Password {
            user: ids.user.clone(),
            password: ids.password.clone(),
        },
    );
    cfg.config_initial = Some(Arc::new(config_departure()));
    cfg.schema = LightSchema::from_yaml(LIGHT_SCHEMA)?;
    cfg.modules = vec![ModuleYang {
        name: MODULE_NAME.to_owned(),
        revision: "2024-01-10".to_owned(),
        namespace_names: NS.to_owned(),
        text: MODULE_YANG.to_owned(),
    }];
    cfg.manual_clock = true;
    cfg.behaviors.outages = spec.outages.clone();
    Ok(Simulator::start(cfg).await?)
}

fn operation_name(xml: &str) -> String {
    let Ok(root) = NodeXml::parse(xml) else {
        return "unreadable".to_owned();
    };
    if root.name == "hello" {
        return "hello".to_owned();
    }
    let Some(op) = root.children.first() else {
        return root.name;
    };
    let has_child = |name: &str| op.children.iter().any(|e| e.name == name);
    let datastore = |container: &str| {
        op.children
            .iter()
            .find(|e| e.name == container)
            .and_then(|c| c.children.first())
            .map(|d| d.name.clone())
            .unwrap_or_default()
    };
    match op.name.as_str() {
        "lock" | "unlock" | "edit-config" => format!("{}:{}", op.name, datastore("target")),
        "get-config" | "validate" => format!("{}:{}", op.name, datastore("source")),
        "commit" if has_child("persist-id") => "commit-confirmation".to_owned(),
        "commit" if has_child("confirmed") => "commit-confirme".to_owned(),
        "cancel-commit" if has_child("persist-id") => "cancel-commit:persist-id".to_owned(),
        other => other.to_owned(),
    }
}

/// Operations received by a NETCONF simulator, in order.
pub fn ops_of(sim: &SimulatorHandle) -> Vec<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| operation_name(&m.xml))
        .collect()
}

/// The assembled testbed.
pub struct Bench {
    pub ids: Ids,
    pub store: Arc<Store>,
    pub netconf_schema: Arc<YangContext>,
    pub sims: BTreeMap<String, SimulatorHandle>,
    pub journal: Arc<Journal>,
    pub adapters: Option<Adapters>,
    pub registry: Arc<InMemoryParticipantRegistry>,
    taps: Mutex<BTreeMap<String, Arc<Tap>>>,
    devices: Mutex<BTreeMap<String, AdapterDevice>>,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
    profile_names: Vec<String>,
    stamp: AtomicU64,
    base: Mutex<Option<CommitNumber>>,
}

impl Bench {
    /// Builds the store, the NETCONF simulators (synchronized) and the adapters (started, no device yet).
    pub async fn create(
        ids: &Ids,
        netconf: Vec<NetconfSpec>,
        adapter_dir: Option<AdapterDir>,
    ) -> R<Bench> {
        let store = Arc::new(Store::in_memory()?);
        let netconf_schema = compile(MODULE_YANG)?;
        let mut profiles = BTreeMap::new();
        for name in [NETCONF_PROFILE, ADAPTER_PROFILE] {
            profiles.insert(
                name.to_owned(),
                DeviceProfile::from_yaml(&profile_yaml(name))?,
            );
        }
        let profile_names: Vec<String> = profiles.keys().cloned().collect();
        let credentials = || CredentialsSource::Environment {
            user: VAR_USER.to_owned(),
            password: VAR_PASSWORD.to_owned(),
        };
        let mut sims = BTreeMap::new();
        let mut by_port = BTreeMap::new();
        for spec in &netconf {
            let sim = start_sim(ids, spec).await?;
            let port = sim.address().port();
            if let Some(profile) = profiles.get(NETCONF_PROFILE) {
                by_port.insert(port, NetconfConnector::per_profile(profile.clone()));
            }
            let device = Device::new(
                &spec.name,
                "127.0.0.1",
                NETCONF_PROFILE,
                credentials(),
                &sim.fingerprint_host_key(),
            )?
            .with_port(port);
            Inventory::on(&store).add(device, &profile_names, "alice", Timestamp(DEPARTURE_MS))?;
            sims.insert(spec.name.clone(), sim);
        }
        let connector = BenchConnector {
            by_port,
            openings: AtomicUsize::new(0),
            retained: Mutex::new(BTreeMap::new()),
        };
        for (i, spec) in netconf.iter().enumerate() {
            let id = DeviceId::new(&spec.name)?;
            let device = Inventory::on(&store)
                .obtain(&id)?
                .ok_or("the NETCONF device is declared")?;
            sync_from_netconf(
                &connector,
                &device,
                None,
                &netconf_schema,
                &store,
                "alice",
                Timestamp(DEPARTURE_MS + 1 + i as u64),
            )
            .await?;
        }
        for sim in sims.values() {
            sim.clear_log();
        }
        let adapters = match adapter_dir {
            Some(dir) => Some(dir.start(Arc::clone(&store)).await?),
            None => None,
        };
        let base = store.last_commit()?;
        Ok(Bench {
            ids: ids.clone(),
            store,
            netconf_schema: Arc::clone(&netconf_schema),
            sims,
            journal: Arc::new(Journal::new_value()),
            adapters,
            registry: Arc::new(InMemoryParticipantRegistry::new()),
            taps: Mutex::new(BTreeMap::new()),
            devices: Mutex::new(BTreeMap::new()),
            connector,
            provider: BenchProvider {
                netconf_schema,
                schemas: Mutex::new(BTreeMap::new()),
                profiles,
            },
            locks: LockManager::new(),
            clock: TestClock(AtomicU64::new(DEPARTURE_MS + 1_000_000)),
            profile_names,
            stamp: AtomicU64::new(DEPARTURE_MS + 10_000),
            base: Mutex::new(base),
        })
    }

    pub fn adapters(&self) -> R<&Adapters> {
        self.adapters.as_ref().ok_or_else(|| "no adapters".into())
    }

    pub fn id(&self, name: &str) -> R<DeviceId> {
        Ok(DeviceId::new(name)?)
    }

    pub fn sim(&self, name: &str) -> R<&SimulatorHandle> {
        self.sims
            .get(name)
            .ok_or_else(|| format!("no simulator {name}").into())
    }

    pub fn tap(&self, name: &str) -> R<Arc<Tap>> {
        lock(&self.taps)
            .get(name)
            .cloned()
            .ok_or_else(|| format!("no participant {name}").into())
    }

    fn next_stamp(&self) -> Timestamp {
        Timestamp(self.stamp.fetch_add(1, Ordering::SeqCst))
    }

    /// Declares a device managed through an adapter, connects it, registers its participant and
    /// (with `sync`) copies its configuration into the store with `sync-from`.
    pub async fn add_adapter_device(&self, spec: AdapterDevice, sync: bool) -> R<Arc<Tap>> {
        let id = DeviceId::new(&spec.name)?;
        let credentials = CredentialsSource::Environment {
            user: VAR_USER.to_owned(),
            password: VAR_PASSWORD.to_owned(),
        };
        let device = Device::new(
            &spec.name,
            "127.0.0.1",
            ADAPTER_PROFILE,
            credentials,
            &rnd("fp")?,
        )?
        .with_capabilities(
            ADAPTER_CAPABILITIES
                .iter()
                .map(|c| (*c).to_owned())
                .collect(),
        );
        Inventory::on(&self.store).add(device, &self.profile_names, "alice", self.next_stamp())?;
        lock(&self.provider.schemas).insert(spec.name.clone(), Arc::clone(&spec.schema));
        lock(&self.devices).insert(spec.name.clone(), spec.clone());
        let tap = self.connect_adapter_device(&spec).await?;
        if sync {
            let backend = self.adapters()?.registry.backend_for(&spec.package).await?;
            guard(sync_from(
                &*backend,
                &id,
                &spec.schema,
                &self.store,
                "alice",
                self.next_stamp(),
                false,
            ))
            .await??;
        }
        Ok(tap)
    }

    async fn connect_adapter_device(&self, spec: &AdapterDevice) -> R<Arc<Tap>> {
        let id = DeviceId::new(&spec.name)?;
        let target = ConnectionTarget {
            device: spec.name.clone(),
            address: spec.address.clone(),
            port: spec.port,
            settings_json: spec.settings.to_string(),
            host_fingerprint: spec.host_fingerprint.clone(),
        };
        let mut secrets = BTreeMap::new();
        if spec.secrets.is_empty() {
            secrets.insert("password".to_owned(), VAR_PASSWORD.to_owned());
        }
        for (name, variable) in &spec.secrets {
            secrets.insert(name.clone(), variable.clone());
        }
        let refs = CredentialRefs::new(Some(VAR_USER.to_owned()), secrets);
        let participant = guard(self.adapters()?.registry.participant_for_device(
            &spec.package,
            id,
            target,
            Arc::clone(&spec.schema),
            refs,
        ))
        .await??;
        let tap = Arc::new(Tap::new(participant, Arc::clone(&self.journal)));
        self.registry
            .register(Arc::clone(&tap) as Arc<dyn ExternalParticipant>);
        lock(&self.taps).insert(spec.name.clone(), Arc::clone(&tap));
        Ok(tap)
    }

    /// Builds the participant of a device again (after its adapter process was restarted).
    pub async fn reconnect_adapter_device(&self, name: &str) -> R<Arc<Tap>> {
        let spec = lock(&self.devices)
            .get(name)
            .cloned()
            .ok_or("unknown adapter device")?;
        self.connect_adapter_device(&spec).await
    }

    /// The backend of an adapter package (started when needed).
    pub async fn backend(&self, package: &str) -> R<Arc<dyn AdapterBackend>> {
        Ok(guard(self.adapters()?.registry.backend_for(package)).await??)
    }

    /// The live configuration of an adapter device, read through its adapter.
    pub async fn live(&self, name: &str) -> R<DataTree> {
        let spec = lock(&self.devices)
            .get(name)
            .cloned()
            .ok_or("unknown adapter device")?;
        let backend = self.backend(&spec.package).await?;
        let text = guard(backend.get_config(name, &[])).await??;
        let text = if text.trim().is_empty() { "{}" } else { &text };
        json_tree(&spec.schema, &serde_json::from_str(text)?)
    }

    /// Holds the connections of a NETCONF device until the condition is true.
    pub fn retain(&self, name: &str, condition: Condition) -> R {
        let port = self.sim(name)?.address().port();
        lock(&self.connector.retained).insert(port, condition);
        Ok(())
    }

    /// Number of NETCONF connections opened so far.
    pub fn openings(&self) -> usize {
        self.connector.openings.load(Ordering::SeqCst)
    }

    pub fn ctx(&self) -> TransactionContext<'_, BenchConnector> {
        let registry: Arc<dyn ParticipantRegistry> = Arc::clone(&self.registry) as _;
        TransactionContext::new(
            &self.store,
            &self.connector,
            &self.locks,
            &self.provider,
            &self.clock,
        )
        .with_participants(registry)
    }

    pub fn options(&self) -> OptionsTransaction {
        OptionsTransaction::new_items("alice", "e2e mixed")
    }

    /// A transaction that sets the wanted tree of each device.
    pub fn transaction(&self, requested: &[(&str, DataTree)]) -> R<Transaction> {
        let mut t = Transaction::new_value();
        for (name, desired) in requested {
            t.modify(self.id(name)?, ModificationTarget::Wanted(desired.clone()))?;
        }
        Ok(t)
    }

    /// Plans then applies; returns the plan and the outcome.
    pub async fn run(
        &self,
        txn: &Transaction,
    ) -> R<(PlanTransaction, Result<TransactionReport, TxnError>)> {
        let ctx = self.ctx();
        let options = self.options();
        let plan = txn.schedule(&ctx, &options)?;
        let outcome = guard(txn.apply(&ctx, &plan, &options)).await?;
        Ok((plan, outcome))
    }

    /// The copy of a device kept in the store.
    pub fn copy(&self, name: &str, schema: &Arc<YangContext>) -> R<ConfigStored> {
        self.store
            .read_config(&self.id(name)?, schema)?
            .ok_or_else(|| format!("no copy of {name}").into())
    }

    /// The copy of the NETCONF router.
    pub fn router_copy(&self, name: &str) -> R<DataTree> {
        Ok(self.copy(name, &self.netconf_schema)?.tree)
    }

    /// Running configuration of a NETCONF simulator.
    pub fn router_running(&self, name: &str) -> R<DataTree> {
        netconf_tree(
            &self.netconf_schema,
            &self.sim(name)?.config(Datastore::Running),
        )
    }

    /// Marks the end of the setup: commits made so far are not counted by [`Self::commits`].
    pub fn settle(&self) -> R {
        *lock(&self.base) = self.store.last_commit()?;
        Ok(())
    }

    /// Commits written since [`Self::settle`] (or since the start of the bench).
    pub fn commits(&self) -> R<Vec<CommitSummary>> {
        let base = *lock(&self.base);
        let mut commits: Vec<CommitSummary> = self
            .store
            .log(&LogFilter::default())?
            .into_iter()
            .filter(|c| base.is_none_or(|b| c.number_value > b))
            .collect();
        commits.reverse();
        Ok(commits)
    }

    /// Configuration commits written since the start of the bench (markers touch no device).
    pub fn commits_config(&self) -> R<Vec<CommitSummary>> {
        Ok(self
            .commits()?
            .into_iter()
            .filter(|c| !c.devices.is_empty())
            .collect())
    }

    /// Process identifiers of the running adapter processes, by package name.
    pub fn adapter_pids(&self) -> R<BTreeMap<String, u32>> {
        Ok(self
            .adapters()?
            .registry
            .status()
            .into_iter()
            .filter_map(|r| r.pid.map(|pid| (r.name, pid)))
            .collect())
    }

    /// Names of the devices a report lists.
    pub fn report_devices(report: &TransactionReport) -> BTreeSet<String> {
        report.devices.iter().map(ToString::to_string).collect()
    }
}

// ---------------------------------------------------------------------------------------
// Outcomes
// ---------------------------------------------------------------------------------------

pub fn failure(outcome: Result<TransactionReport, TxnError>) -> R<TxnError> {
    match outcome {
        Err(e) => Ok(e),
        Ok(report) => Err(format!("a failure was expected, got {report:?}").into()),
    }
}

pub fn succeeded(outcome: Result<TransactionReport, TxnError>) -> R<TransactionReport> {
    outcome.map_err(|e| format!("a success was expected, got {e:?}").into())
}

pub fn version_of(report: &TransactionReport) -> R<CommitNumber> {
    match &report.outcome {
        TransactionResult::WasApplied { version } => Ok(*version),
        other => Err(format!("WasApplied expected, got {other:?}").into()),
    }
}

/// Text of the section of a device in a plan display (`--- <device>` up to the next section).
pub fn section(display: &str, device: &str) -> String {
    let marker = format!("--- {device}");
    let Some(start) = display.find(&marker) else {
        return String::new();
    };
    let rest = &display[start + marker.len()..];
    match rest.find("\n--- ") {
        Some(end) => rest[..end].to_owned(),
        None => rest.to_owned(),
    }
}

/// Writes a fresh commit with a marker message (no device touched), as a crash would leave.
pub fn write_marker(store: &Store, message: &str, stamp: u64) -> R<CommitNumber> {
    Ok(store.validate_commit(NewCommit {
        author: "alice".to_owned(),
        message: message.to_owned(),
        timestamp: Timestamp(stamp),
        changes: Vec::new(),
    })?)
}

// ---------------------------------------------------------------------------------------
// Notification sinks
// ---------------------------------------------------------------------------------------

/// Receives the alarms of a notification hub and the results of the resynchronizations.
#[derive(Default)]
pub struct Sinks {
    pub alarms: Mutex<Vec<(String, AlarmSeverity)>>,
    pub resyncs: Mutex<Vec<String>>,
    pub statuses: Mutex<Vec<CheckSyncStatus>>,
    changed: Notify,
}

impl Sinks {
    /// Waits until the condition holds (event driven).
    pub async fn wait<F: Fn(&Sinks) -> bool>(&self, condition: F) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if condition(self) {
                return;
            }
            notified.await;
        }
    }
}

impl AlarmSink for Sinks {
    fn raise_alarm(&self, device: &DeviceId, severity: AlarmSeverity, _: &str, _: &str) {
        lock(&self.alarms).push((device.to_string(), severity));
        self.changed.notify_waiters();
    }
}

impl EventSink for Sinks {
    fn emit_event(&self, _: &DeviceId, _: &str, _: &str) {}
}

/// Resynchronization request: runs `check-sync` on the device, as the server does.
pub struct Resync {
    sinks: Arc<Sinks>,
    backend: Arc<dyn AdapterBackend>,
    store: Arc<Store>,
    schema: Arc<YangContext>,
}

impl Resync {
    pub fn new(
        sinks: &Arc<Sinks>,
        backend: Arc<dyn AdapterBackend>,
        store: Arc<Store>,
        schema: Arc<YangContext>,
    ) -> Resync {
        Resync {
            sinks: Arc::clone(sinks),
            backend,
            store,
            schema,
        }
    }
}

impl ResyncSink for Resync {
    fn request_resync(&self, device: &DeviceId) {
        lock(&self.sinks.resyncs).push(device.to_string());
        let (sinks, backend, store, schema, device) = (
            Arc::clone(&self.sinks),
            Arc::clone(&self.backend),
            Arc::clone(&self.store),
            Arc::clone(&self.schema),
            device.clone(),
        );
        tokio::spawn(async move {
            if let Ok(report) = check_sync(&*backend, &device, &schema, &store, false, false).await
            {
                lock(&sinks.statuses).push(report.status);
            }
            sinks.changed.notify_waiters();
        });
    }
}
