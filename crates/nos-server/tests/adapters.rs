//! Locked acceptance tests (WP1111T): adapter-managed devices inside `nos-server`.
//!
//! The server reads an `adapters:` section, loads the adapter package catalog, supervises the
//! adapter processes and routes the devices whose profile says `transport: adapter` through them
//! (`sync-from`, `check-sync`, `compare-config`, transaction plan, transaction commit, events and
//! alarms). Every test opens a real `Server` on a private temporary directory and runs the real
//! `nos-mock-adapter` binary as a `process` package, started through a tiny shell launcher that
//! records its process identifier. Device, package, profile and value names are random per run.
//! Waits are on events (a process appearing or disappearing, an alarm in the table, a metric
//! line) with a wide guard delay, never on a measured duration.
//!
//! The assembly does not exist yet when these tests are written, so the file compiles against the
//! current API only. The choices that follow are therefore part of the lock (also in the report):
//!
//! - the configuration is read with `nos_server::config::load_j4`; the server is opened with
//!   `Server::open(&load_j4(path)?.base)`, so the adapters settings must travel in
//!   `ConfigurationJ4::base` (type `Configuration`). The parsed settings are checked through the
//!   derived `Debug` text, which must show the YAML key names (`start_failures: 5`,
//!   `allow_best_effort: false`) and the configured values;
//! - the mock binary is looked up next to the test executable (`target/<profile>/nos-mock-adapter`)
//!   and built with `cargo build -p nos-adapter --bin nos-mock-adapter` when it is missing;
//! - the plan of `commit dry-run` is read with `transaction plan` (the `outformat native` keyword
//!   does not exist in the interactive CLI); the native text of the plan is part of that output;
//! - a server dropped without any explicit call must leave no adapter process (shutdown by `Drop`);
//! - alarms are read back from the store: `Server::persist_alarms_j7` then a second `AlarmTable`
//!   opened on `Server::shared_store`;
//! - metrics are read with `observability::write_metrics`; each adapter appears with the label
//!   `adapter="<package>"` in `nos_adapter_restarts_total`, `nos_adapter_lost_streams_total` and
//!   `nos_adapter_dropped_notifications_total`;
//! - a server without `adapters:` refuses to declare a device whose profile uses an adapter, and
//!   the refusal names the section (`adapters`) and the package;
//! - the credentials of an adapter device come from the profile `credential_refs` (environment
//!   variable names); the tests use the variables Cargo sets for every test run.

use std::error::Error;
use std::fmt::Display;
use std::future::Future;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex, Once, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use nos_devices::alarms::{Alarm, AlarmFilter, AlarmSettings, AlarmTable};
use nos_devices::inventory::{CredentialsSource, Device};
use nos_north::commands::{Engine, ExitCode, execute_j2};
use nos_north::tls::{Core, DeviceRequest, Identity, Listener, Method, NorthDeviceRecord};
use nos_server::assembly::{Server, ServerCore};
use nos_server::cluster::{
    ClusterAlarmSignal, ClusterNode, ConfigNode, LeaderTasks, ResumptionReport, TaskErrorCategory,
};
use nos_server::config::load_j4;
use nos_store::engine::DeviceId;
use nos_store::replication::{
    ConfigCluster, PairConfigure, RaftTimeouts, Role, network::NodeCertificates,
};
use nos_testkit::sim_netconf::{ConfigSimulator, ModuleYang, Simulator, SimulatorHandle};
use nos_testkit::sim_sros::{MODULE_NOKIA_CONF_TEST, config_sros};
use nos_testkit::sim_store::NodeXml;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use tracing_subscriber::layer::SubscriberExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(90);
const POLL: Duration = Duration::from_millis(20);

const ADAPTER_YANG: &str = "module adapt-test {\n  yang-version 1.1;\n  namespace \"urn:example:adapt-test\";\n  prefix at;\n  container system {\n    leaf name { type string; }\n    leaf description { type string; }\n  }\n}\n";

const PLACEHOLDER_FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const NOKIA_INITIAL_XML: &str = "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><configure xmlns=\"urn:nokia.com:sros:ns:yang:sr:conf\"><system><name>sr-initial</name><location>test-lab</location></system></configure></data>";

const NOKIA_CAPABILITY: &str =
    "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01";

// ------------------------------------------------------------------ small helpers

fn s<E: Display>(error: E) -> String {
    error.to_string()
}

fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Awaits `fut` with the guard delay, so a hang becomes a failure.
async fn guard<F: Future>(fut: F) -> R<F::Output> {
    tokio::time::timeout(GUARD, fut)
        .await
        .map_err(|_| "guard delay elapsed".into())
}

/// Polls `f` until it returns a value (event wait), failing after the guard delay.
async fn wait_until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> R<T> {
    let deadline = Instant::now() + GUARD;
    loop {
        if let Some(value) = f() {
            return Ok(value);
        }
        if Instant::now() > deadline {
            return Err(format!("timed out waiting for: {what}").into());
        }
        tokio::time::sleep(POLL).await;
    }
}

/// `true` when the process exists and is not a zombie.
fn pid_alive(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    match stat.rsplit_once(')') {
        Some((_, rest)) => {
            let state = rest.trim_start().chars().next();
            state != Some('Z') && state != Some('X')
        }
        None => false,
    }
}

fn kill9(pid: u32) {
    let _ = Command::new("kill").arg("-9").arg(pid.to_string()).status();
}

fn recorded_pids(path: &Path) -> Vec<u32> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

fn env_value(name: &str) -> R<String> {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("environment variable {name} is not set").into()),
    }
}

// ------------------------------------------------------------------ journal (tracing events)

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

fn journal_buffer() -> &'static LogBuf {
    static BUFFER: OnceLock<LogBuf> = OnceLock::new();
    BUFFER.get_or_init(LogBuf::default)
}

/// Installs the global subscriber that records every event of the process (once per binary).
fn init_journal() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(journal_buffer().clone())
                .with_ansi(false),
        );
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

fn journal() -> String {
    String::from_utf8_lossy(&locked(&journal_buffer().0)).into_owned()
}

// ------------------------------------------------------------------ mock adapter binary

fn mock_binary() -> R<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot find the target directory")?;
    let path = dir.join("nos-mock-adapter");
    if !path.is_file() {
        static BUILD: Mutex<()> = Mutex::new(());
        let _guard = locked(&BUILD);
        if !path.is_file() {
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
            let status = Command::new(cargo)
                .args(["build", "-p", "nos-adapter", "--bin", "nos-mock-adapter"])
                .status()?;
            if !status.success() || !path.is_file() {
                return Err("cannot build nos-mock-adapter".into());
            }
        }
    }
    Ok(path)
}

// ------------------------------------------------------------------ fixture

/// How the shell launcher of a package behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Launcher {
    /// Records its pid and becomes the mock adapter, at every launch.
    Normal,
    /// Like `Normal` for the first launch; any later launch exits at once with status 1.
    OnlyOnce,
}

/// One adapter package, its profile and its device.
#[derive(Clone)]
struct Spec {
    pkg: String,
    profile: String,
    device: String,
    /// Name currently held by the adapter for the device (`system/name`).
    name: String,
    launcher: Launcher,
    /// Flow mapping written as `credential_refs` in the profile (`None`: no refs).
    refs: Option<String>,
    /// The package is not written on disk (profile only).
    missing: bool,
    /// Notifications of the script, as JSON object texts (values are plain identifiers).
    notifications: Vec<String>,
    /// Fail points of the script, as JSON object texts.
    fail_points: Vec<String>,
}

impl Spec {
    fn new() -> R<Self> {
        Ok(Self {
            pkg: format!("ad{}", random_hex(4)?),
            profile: format!("pf{}", random_hex(4)?),
            device: format!("dv{}", random_hex(3)?),
            name: format!("n{}", random_hex(4)?),
            launcher: Launcher::Normal,
            refs: None,
            missing: false,
            notifications: Vec::new(),
            fail_points: Vec::new(),
        })
    }

    fn only_once(mut self) -> Self {
        self.launcher = Launcher::OnlyOnce;
        self
    }

    fn refs(mut self, refs: &str) -> Self {
        self.refs = Some(refs.to_owned());
        self
    }

    fn missing(mut self) -> Self {
        self.missing = true;
        self
    }

    fn alarm_after(mut self, after_ms: u64, text: &str) -> Self {
        self.notifications.push(format!(
            "{{\"after_ms\": {after_ms}, \"device\": \"{}\", \"kind\": \"ALARM\", \"severity\": \"major\", \"payload\": {{}}, \"native_text\": \"{text}\"}}",
            self.device
        ));
        self
    }

    fn reject_commit(mut self, message: &str) -> Self {
        self.fail_points.push(format!(
            "{{\"rpc\": \"Commit\", \"nth\": 1, \"fault\": {{\"code\": \"REJECTED_BY_DEVICE\", \"message\": \"{message}\", \"effect\": \"UNCHANGED\"}}}}"
        ));
        self
    }

    fn script(&self) -> String {
        format!(
            "{{\"capabilities\": {{\"atomic_commit\": true, \"rollback\": \"native\", \"fingerprint\": \"hash_of_config\", \"fingerprint_cheap\": true, \"notifications\": {}, \"state_data\": false, \"actions\": false}}, \"devices\": {{\"{}\": {{\"config\": {{\"adapt-test:system\": {{\"name\": \"{}\"}}}}, \"state\": {{}}}}}}, \"fail_points\": [{}], \"notifications\": [{}]}}",
            !self.notifications.is_empty(),
            self.device,
            self.name,
            self.fail_points.join(", "),
            self.notifications.join(", "),
        )
    }
}

/// A server on a private temporary directory, with its adapter packages and profiles.
struct Bench {
    root: PathBuf,
    specs: Vec<Spec>,
    server: Option<Arc<Server>>,
}

impl Bench {
    fn path(root: &Path, name: &str) -> PathBuf {
        root.join(name)
    }

    fn new_root() -> R<PathBuf> {
        let root = std::env::temp_dir().join(format!("ns{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&root)?;
        for sub in ["state", "packages", "profiles", "data", "cache"] {
            std::fs::create_dir(root.join(sub))?;
        }
        Ok(root)
    }

    fn pids_file(&self, spec: &Spec) -> PathBuf {
        Self::path(&self.root, &format!("{}.pids", spec.pkg))
    }

    fn script_file(&self, spec: &Spec) -> PathBuf {
        Self::path(&self.root, &format!("{}.script.json", spec.pkg))
    }

    fn write_script(&self, spec: &Spec) -> R {
        std::fs::write(self.script_file(spec), spec.script())?;
        Ok(())
    }

    fn write_package(&self, spec: &Spec, mock: &Path) -> R {
        let dir = self.root.join("packages").join(&spec.pkg);
        std::fs::create_dir_all(dir.join("bin"))?;
        std::fs::create_dir_all(dir.join("yang"))?;
        std::fs::write(dir.join("yang").join("adapt-test.yang"), ADAPTER_YANG)?;
        std::fs::write(dir.join("README.md"), format!("# {}\n", spec.pkg))?;
        self.write_script(spec)?;
        let once = match spec.launcher {
            Launcher::Normal => String::new(),
            Launcher::OnlyOnce => {
                let count = Self::path(&self.root, &format!("{}.count", spec.pkg));
                format!(
                    "if [ -e '{0}' ]; then exit 1; fi\n: > '{0}'\n",
                    count.to_string_lossy()
                )
            }
        };
        let launcher = format!(
            "#!/bin/sh\necho $$ >> '{}'\n{}exec '{}' --script '{}'\n",
            self.pids_file(spec).to_string_lossy(),
            once,
            mock.to_string_lossy(),
            self.script_file(spec).to_string_lossy(),
        );
        let executable = dir.join("bin").join("adapter");
        std::fs::write(&executable, launcher)?;
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755))?;
        std::fs::write(
            dir.join("adapter.yaml"),
            format!(
                "name: {}\nversion: 0.1.0\nprotocol: nos.adapter.v1\nruntime:\n  type: process\n  executable: bin/adapter\n  args: []\n  env: {{}}\nyang_dir: yang\n",
                spec.pkg
            ),
        )?;
        Ok(())
    }

    fn write_profile(&self, spec: &Spec) -> R {
        let dir = self.root.join("profiles").join(&spec.profile);
        std::fs::create_dir_all(&dir)?;
        let refs = match &spec.refs {
            Some(refs) => format!("  credential_refs: {refs}\n"),
            None => String::new(),
        };
        std::fs::write(
            dir.join("profil.yaml"),
            format!(
                "name: {}\nbrand: example\nmodel: box\nfamily: box\nsupport_level: simulateur\ntransport:\n  type: adapter\n  package: {}\n  settings: {{}}\n{}modules:\n  source: adapter\n",
                spec.profile, spec.pkg, refs
            ),
        )?;
        Ok(())
    }

    /// Writes the files and opens the server. `with_section` false: no `adapters:` section.
    async fn build(specs: Vec<Spec>, with_section: bool, with_router_profile: bool) -> R<Self> {
        let root = Self::new_root()?;
        let mut bench = Self {
            root,
            specs,
            server: None,
        };
        let mock = mock_binary()?;
        for spec in bench.specs.clone() {
            if !spec.missing {
                bench.write_package(&spec, &mock)?;
            }
            bench.write_profile(&spec)?;
        }
        if with_router_profile {
            let source =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profils/nokia-sros/profil.yaml");
            let dir = bench.root.join("profiles").join("nokia-sros");
            std::fs::create_dir_all(&dir)?;
            std::fs::copy(source, dir.join("profil.yaml"))?;
        }
        let root_text = bench.root.to_string_lossy().into_owned();
        let mut yaml = format!(
            "version: 1\ndata: {root_text}/data\ncache_schemas: {root_text}/cache\nprofiles: {root_text}/profiles\n"
        );
        if with_section {
            yaml.push_str(&format!(
                "adapters:\n  directory: {root_text}/packages\n  state_directory: {root_text}/state\n  startup_timeout_s: 30\n  health_interval_s: 3600\n  restart:\n    initial_s: 1\n    max_s: 1\n    start_failures: 3\n"
            ));
        }
        let file = bench.root.join("nos.yaml");
        std::fs::write(&file, yaml)?;
        let configuration = load_j4(&file).map_err(s)?;
        let server = Server::open(&configuration.base).map_err(s)?;
        bench.server = Some(Arc::new(server));
        Ok(bench)
    }

    async fn new(specs: Vec<Spec>) -> R<Self> {
        Self::build(specs, true, false).await
    }

    fn server(&self) -> R<&Arc<Server>> {
        self.server.as_ref().ok_or_else(|| "server dropped".into())
    }

    fn pids(&self, index: usize) -> Vec<u32> {
        self.specs
            .get(index)
            .map(|spec| recorded_pids(&self.pids_file(spec)))
            .unwrap_or_default()
    }

    fn all_pids(&self) -> Vec<u32> {
        (0..self.specs.len()).flat_map(|i| self.pids(i)).collect()
    }

    fn device_id(&self, index: usize) -> R<DeviceId> {
        let spec = self.specs.get(index).ok_or("no such spec")?;
        DeviceId::new(&spec.device).map_err(|e| s(e).into())
    }

    fn new_device(&self, index: usize) -> R<Device> {
        let spec = self.specs.get(index).ok_or("no such spec")?;
        Device::new(
            &spec.device,
            "127.0.0.1",
            &spec.profile,
            CredentialsSource::Environment {
                user: "CARGO_PKG_NAME".to_owned(),
                password: "CARGO_MANIFEST_DIR".to_owned(),
            },
            PLACEHOLDER_FINGERPRINT,
        )
        .map_err(|e| s(e).into())
    }

    /// Declares the device of `specs[index]` through the engine.
    async fn declare(&self, index: usize) -> R {
        let device = self.new_device(index)?;
        guard(self.server()?.add_device(device, "tester"))
            .await?
            .map_err(s)?;
        Ok(())
    }

    /// Changes the configuration held by the adapter behind the server's back: a new script,
    /// then the adapter process is killed and the supervisor relaunches it with the new script.
    async fn change_out_of_band(&mut self, index: usize, new_name: &str) -> R {
        let before = self.pids(index);
        let last = *before.last().ok_or("adapter was never launched")?;
        if let Some(spec) = self.specs.get_mut(index) {
            spec.name = new_name.to_owned();
        }
        let spec = self.specs.get(index).ok_or("no such spec")?.clone();
        self.write_script(&spec)?;
        kill9(last);
        let count = before.len();
        wait_until("adapter relaunched", || {
            (self.pids(index).len() > count).then_some(())
        })
        .await
    }

    fn core(&self) -> R<ServerCore> {
        let schema = schema_of(ADAPTER_YANG)?;
        Ok(ServerCore::new(Arc::clone(self.server()?), schema))
    }

    async fn cmd(&self, args: &[&str]) -> R<Out> {
        cmd(self.server()?, args).await
    }

    /// Drops the server (no explicit shutdown call).
    fn drop_server(&mut self) {
        self.server = None;
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        self.server = None;
        for index in 0..self.specs.len() {
            for pid in self.pids(index) {
                kill9(pid);
            }
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn schema_of(yang: &str) -> R<Arc<YangContext>> {
    let context = ContextBuilder::new()
        .add_module_text(yang, FormatSource::Yang)
        .map_err(s)?
        .compile()
        .map_err(s)?;
    Ok(Arc::new(context))
}

fn identity() -> Identity {
    Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Cli,
    )
    .with_session(1)
}

// ------------------------------------------------------------------ commands

struct Out {
    code: ExitCode,
    out: String,
    err: String,
}

impl Out {
    fn all(&self) -> String {
        format!("{}{}", self.err, self.out)
    }

    fn succeeded(&self) -> bool {
        self.code == ExitCode::Success
    }
}

async fn cmd(server: &Server, args: &[&str]) -> R<Out> {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let (mut out, mut err) = (Vec::<u8>::new(), Vec::<u8>::new());
    let code = guard(execute_j2(&args, server, &mut out, &mut err)).await?;
    Ok(Out {
        code,
        out: String::from_utf8_lossy(&out).into_owned(),
        err: String::from_utf8_lossy(&err).into_owned(),
    })
}

fn annex(server: &Server, device: &DeviceId) -> R<Option<String>> {
    let key = format!("adapter/fingerprint/{device}");
    let bytes = server.shared_store().read_annex(&key).map_err(s)?;
    Ok(bytes.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

fn alarms_of(server: &Server) -> R<Vec<Alarm>> {
    server.persist_alarms_j7().map_err(s)?;
    let table = AlarmTable::open(server.shared_store(), AlarmSettings::by_default()).map_err(s)?;
    Ok(table.list_entries(AlarmFilter::default()).map_err(s)?)
}

// ------------------------------------------------------------------ NETCONF router (simulator)

struct Router {
    id: String,
    _simulator: SimulatorHandle,
}

async fn add_router(bench: &Bench) -> R<Router> {
    let user = env_value("CARGO_PKG_NAME")?;
    let password = env_value("CARGO_MANIFEST_DIR")?;
    let mut config: ConfigSimulator = config_sros("adapters-test", &user, &password);
    config.with_validate = true;
    config
        .capabilities_additional
        .push(NOKIA_CAPABILITY.to_owned());
    config.modules.push(ModuleYang {
        name: "nokia-conf".to_owned(),
        revision: "2025-10-01".to_owned(),
        namespace_names: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
        text: MODULE_NOKIA_CONF_TEST.to_owned(),
    });
    config.config_initial = Some(Arc::new(NodeXml::parse(NOKIA_INITIAL_XML).map_err(s)?));
    let simulator = Simulator::start(config).await.map_err(s)?;
    let id = format!("rt{}", random_hex(3)?);
    let did = DeviceId::new(&id).map_err(s)?;
    let schema = schema_of(MODULE_NOKIA_CONF_TEST)?;
    let core = ServerCore::new(Arc::clone(bench.server()?), schema);
    let record = NorthDeviceRecord {
        id: did.clone(),
        address: Some("127.0.0.1".to_owned()),
        port: Some(simulator.address().port()),
        profile: Some("nokia-sros".to_owned()),
        identifiers: Some(("CARGO_PKG_NAME".to_owned(), "CARGO_MANIFEST_DIR".to_owned())),
    };
    guard(core.manage_device(&identity(), DeviceRequest::Declare(record)))
        .await?
        .map_err(s)?;
    guard(core.manage_device(&identity(), DeviceRequest::RecoverHostKeys(did)))
        .await?
        .map_err(s)?;
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "router sync-from: {}", synced.all());
    Ok(Router {
        id,
        _simulator: simulator,
    })
}

// ------------------------------------------------------------------ configuration tests

fn config_text(root: &Path, extra: &str) -> R<PathBuf> {
    let root_text = root.to_string_lossy();
    let file = root.join(format!("c{}.yaml", random_hex(3)?));
    std::fs::write(
        &file,
        format!(
            "version: 1\ndata: {root_text}/data\ncache_schemas: {root_text}/cache\nprofiles: {root_text}/profiles\n{extra}"
        ),
    )?;
    Ok(file)
}

fn load_text(file: &Path) -> Result<String, String> {
    load_j4(file)
        .map(|configuration| format!("{configuration:?}"))
        .map_err(|e| format!("{e:#}"))
}

#[test]
fn srv_adapters_section_is_parsed_with_defaults() -> R {
    // exigence: BRIEF-SEC-1
    let root = Bench::new_root()?;
    let packages = format!("{}/pk{}", root.display(), random_hex(3)?);
    let state = format!("{}/st{}", root.display(), random_hex(3)?);
    let minimal = config_text(&root, &format!("adapters:\n  directory: {packages}\n"))?;
    let text = load_text(&minimal)?;
    assert!(text.contains(&packages), "directory missing: {text}");
    assert!(
        text.contains("start_failures: 5"),
        "default start_failures missing: {text}"
    );
    assert!(
        text.contains("allow_best_effort: false"),
        "default allow_best_effort missing: {text}"
    );
    let full = config_text(
        &root,
        &format!(
            "adapters:\n  directory: {packages}\n  state_directory: {state}\n  startup_timeout_s: 37\n  health_interval_s: 41\n  restart:\n    initial_s: 3\n    max_s: 59\n    start_failures: 7\n  max_message_bytes: 2097152\n  allow_best_effort: true\n"
        ),
    )?;
    let text = load_text(&full)?;
    for expected in [
        packages.as_str(),
        state.as_str(),
        "37",
        "41",
        "59",
        "start_failures: 7",
        "2097152",
        "allow_best_effort: true",
    ] {
        assert!(text.contains(expected), "{expected} missing: {text}");
    }
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn srv_unknown_adapters_key_is_refused() -> R {
    // exigence: BRIEF-SEC-1
    let root = Bench::new_root()?;
    let packages = format!("{}/pk{}", root.display(), random_hex(3)?);
    let control = config_text(
        &root,
        &format!("adapters:\n  directory: {packages}\n  restart:\n    initial_s: 2\n"),
    )?;
    load_text(&control)?;
    let key = format!("zz_{}", random_hex(4)?);
    let top = config_text(
        &root,
        &format!("adapters:\n  directory: {packages}\n  {key}: 1\n"),
    )?;
    let refusal = load_text(&top)
        .err()
        .ok_or("unknown top-level key accepted")?;
    assert!(refusal.contains(&key), "key not named: {refusal}");
    let nested_key = format!("yy_{}", random_hex(4)?);
    let nested = config_text(
        &root,
        &format!("adapters:\n  directory: {packages}\n  restart:\n    {nested_key}: 1\n"),
    )?;
    let refusal = load_text(&nested)
        .err()
        .ok_or("unknown nested key accepted")?;
    assert!(refusal.contains(&nested_key), "key not named: {refusal}");
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_no_adapters_section_changes_nothing() -> R {
    // exigence: BRIEF-PROD-3
    let bench = Bench::build(vec![Spec::new()?], false, true).await?;
    let router = add_router(&bench).await?;
    let check = bench.cmd(&["equipement", &router.id, "check-sync"]).await?;
    assert!(
        check.succeeded() && check.all().contains("en phase"),
        "NETCONF check-sync: {}",
        check.all()
    );
    let listing = bench.cmd(&["equipements"]).await?;
    assert!(listing.succeeded() && listing.all().contains(&router.id));
    // Without the section there is no catalog: an adapter device cannot be declared.
    let spec = bench.specs.first().ok_or("no spec")?.clone();
    let device = bench.new_device(0)?;
    let refusal = match guard(bench.server()?.add_device(device, "tester")).await? {
        Ok(_) => return Err("adapter device declared without an adapters section".into()),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(refusal.contains("adapters"), "section not named: {refusal}");
    assert!(refusal.contains(&spec.pkg), "package not named: {refusal}");
    assert!(
        bench.all_pids().is_empty(),
        "an adapter process was started"
    );
    assert!(
        !bench.root.join("state").join("adapters").exists(),
        "socket directory created without the section"
    );
    Ok(())
}

// ------------------------------------------------------------------ lifecycle tests

#[tokio::test(flavor = "multi_thread")]
async fn srv_adapter_process_starts_on_first_use_not_at_boot() -> R {
    // exigence: NSO-DEVICE-CONNECT-01
    let bench = Bench::new(vec![Spec::new()?]).await?;
    assert!(bench.pids(0).is_empty(), "adapter launched at boot");
    bench.declare(0).await?;
    assert!(
        bench.pids(0).is_empty(),
        "adapter launched by the declaration"
    );
    let id = bench.specs.first().ok_or("no spec")?.device.clone();
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let pids = bench.pids(0);
    assert_eq!(pids.len(), 1, "exactly one launch expected: {pids:?}");
    assert!(
        pids.iter().all(|pid| pid_alive(*pid)),
        "adapter is not running: {pids:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_declaring_a_device_with_an_unknown_adapter_package_is_refused() -> R {
    // exigence: NSO-DEVICE-NEDID-04
    let known = Spec::new()?;
    let unknown = Spec::new()?.missing();
    let bench = Bench::new(vec![known, unknown.clone()]).await?;
    // Positive control: the device of the known package is accepted.
    bench.declare(0).await?;
    // Engine path.
    let device = bench.new_device(1)?;
    let refusal = match guard(bench.server()?.add_device(device, "tester")).await? {
        Ok(_) => return Err("device with an unknown package accepted".into()),
        Err(e) => format!("{e} | {e:?}"),
    };
    assert!(
        refusal.contains(&unknown.pkg),
        "package not named: {refusal}"
    );
    // CLI path.
    let core = bench.core()?;
    let record = NorthDeviceRecord {
        id: bench.device_id(1)?,
        address: Some("127.0.0.1".to_owned()),
        port: None,
        profile: Some(unknown.profile.clone()),
        identifiers: Some(("CARGO_PKG_NAME".to_owned(), "CARGO_MANIFEST_DIR".to_owned())),
    };
    let refusal =
        match guard(core.manage_device(&identity(), DeviceRequest::Declare(record))).await? {
            Ok(result) => return Err(format!("CLI declaration accepted: {}", result.text).into()),
            Err(e) => format!("{e} | {e:?}"),
        };
    assert!(
        refusal.contains(&unknown.pkg),
        "package not named: {refusal}"
    );
    let listing = bench.cmd(&["equipements"]).await?;
    assert!(
        !listing.all().contains(&unknown.device),
        "refused device was recorded: {}",
        listing.all()
    );
    Ok(())
}

// ------------------------------------------------------------------ device commands

#[tokio::test(flavor = "multi_thread")]
async fn srv_sync_from_an_adapter_device_stores_the_copy() -> R {
    // exigence: NSO-DEVICE-SYNCFROM-01
    let bench = Bench::new(vec![Spec::new()?]).await?;
    bench.declare(0).await?;
    let spec = bench.specs.first().ok_or("no spec")?.clone();
    let did = bench.device_id(0)?;
    assert!(annex(bench.server()?, &did)?.is_none());
    let before = bench
        .cmd(&["equipement", &spec.device, "show-config"])
        .await?;
    assert!(!before.all().contains(&spec.name), "copy before sync-from");
    let synced = bench
        .cmd(&["equipement", &spec.device, "sync-from"])
        .await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let shown = bench
        .cmd(&["equipement", &spec.device, "show-config"])
        .await?;
    assert!(
        shown.succeeded() && shown.all().contains(&spec.name),
        "stored copy: {}",
        shown.all()
    );
    let fingerprint = annex(bench.server()?, &did)?.ok_or("fingerprint annex missing")?;
    assert!(!fingerprint.trim().is_empty(), "empty fingerprint annex");
    let log = guard(bench.server()?.log(Some(&did))).await?.map_err(s)?;
    assert!(!log.is_empty(), "no commit recorded for the device");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_check_sync_an_adapter_device_uses_the_fingerprint() -> R {
    // exigence: NSO-DEVICE-CHECKSYNC-03
    let mut bench = Bench::new(vec![Spec::new()?]).await?;
    bench.declare(0).await?;
    let id = bench.specs.first().ok_or("no spec")?.device.clone();
    let did = bench.device_id(0)?;
    let never = bench.cmd(&["equipement", &id, "check-sync"]).await?;
    assert!(
        never.all().contains("jamais synchronisé"),
        "never synced: {}",
        never.all()
    );
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let in_phase = bench.cmd(&["equipement", &id, "check-sync"]).await?;
    assert!(
        in_phase.succeeded() && in_phase.all().contains("en phase"),
        "in phase: {}",
        in_phase.all()
    );
    let expected = annex(bench.server()?, &did)?.ok_or("fingerprint annex missing")?;
    bench
        .change_out_of_band(0, &format!("oob{}", random_hex(4)?))
        .await?;
    let drift = bench.cmd(&["equipement", &id, "check-sync"]).await?;
    assert_eq!(drift.code, ExitCode::Drift, "out of sync: {}", drift.all());
    let text = drift.all();
    assert!(
        text.contains("received") && text.contains("expected"),
        "received / expected wording missing: {text}"
    );
    assert!(
        text.contains(expected.trim()),
        "expected fingerprint missing: {text}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_compare_config_an_adapter_device_gives_the_netconf_style_diff() -> R {
    // exigence: NSO-DEVICE-COMPARE-02
    let mut bench = Bench::new(vec![Spec::new()?]).await?;
    bench.declare(0).await?;
    let spec = bench.specs.first().ok_or("no spec")?.clone();
    let id = spec.device.clone();
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let same = bench.cmd(&["equipement", &id, "compare-config"]).await?;
    assert!(
        same.succeeded() && same.out.trim().is_empty(),
        "no difference expected: {}",
        same.all()
    );
    let new_name = format!("oob{}", random_hex(4)?);
    bench.change_out_of_band(0, &new_name).await?;
    let diff = bench.cmd(&["equipement", &id, "compare-config"]).await?;
    assert_eq!(diff.code, ExitCode::Drift, "difference: {}", diff.all());
    let lines: Vec<&str> = diff.out.lines().collect();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("- ") && l.contains("system/name") && l.contains(&spec.name)),
        "removed line missing: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("+ ") && l.contains("system/name") && l.contains(&new_name)),
        "added line missing: {lines:?}"
    );
    Ok(())
}

// ------------------------------------------------------------------ transactions

#[tokio::test(flavor = "multi_thread")]
async fn srv_commit_dry_run_native_shows_the_adapter_plan() -> R {
    // exigence: NSO-TXN-DRYRUN-03
    let bench = Bench::build(vec![Spec::new()?], true, true).await?;
    bench.declare(0).await?;
    let id = bench.specs.first().ok_or("no spec")?.device.clone();
    let router = add_router(&bench).await?;
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let value = random_hex(4)?;
    let router_value = random_hex(4)?;
    let adapter_set = format!("/adapt-test:system/description={value}");
    let router_set = format!("/nokia-conf:configure/system/location={router_value}");
    let plan = bench
        .cmd(&[
            "transaction",
            "plan",
            "--equipement",
            &router.id,
            "--set",
            &router_set,
            "--equipement",
            &id,
            "--set",
            &adapter_set,
        ])
        .await?;
    assert!(plan.succeeded(), "plan: {}", plan.all());
    let text = plan.all();
    assert!(
        text.contains(&format!("équipement : {id}")),
        "adapter section missing: {text}"
    );
    assert!(
        text.contains(&format!("équipement : {}", router.id)),
        "router section missing: {text}"
    );
    assert!(
        text.contains("system/description"),
        "adapter native step missing: {text}"
    );
    assert!(
        text.contains("garantie"),
        "adapter guarantee missing: {text}"
    );
    assert!(
        text.contains("edit-config"),
        "router native step missing: {text}"
    );
    // Nothing was written by the plan.
    let compare = bench.cmd(&["equipement", &id, "compare-config"]).await?;
    assert!(
        compare.succeeded() && compare.out.trim().is_empty(),
        "plan changed the adapter: {}",
        compare.all()
    );
    let shown = bench.cmd(&["equipement", &id, "show-config"]).await?;
    assert!(!shown.all().contains(&value), "plan changed the copy");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_commit_to_an_adapter_device_goes_through_the_transaction_participant() -> R {
    // exigence: NSO-TXN-ATOMIQUE-01
    let refused = format!("refused-{}", random_hex(4)?);
    let bench = Bench::new(vec![Spec::new()?, Spec::new()?.reject_commit(&refused)]).await?;
    bench.declare(0).await?;
    bench.declare(1).await?;
    // Accepted commit on the first device.
    let id = bench.specs.first().ok_or("no spec")?.device.clone();
    let did = bench.device_id(0)?;
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let before = annex(bench.server()?, &did)?.ok_or("fingerprint annex missing")?;
    let value = random_hex(4)?;
    let set = format!("/adapt-test:system/description={value}");
    let applied = bench
        .cmd(&[
            "transaction",
            "appliquer",
            "--equipement",
            &id,
            "--set",
            &set,
            "--message",
            "wp1111t",
            "--auteur",
            "tester",
        ])
        .await?;
    assert!(applied.succeeded(), "commit: {}", applied.all());
    let compare = bench.cmd(&["equipement", &id, "compare-config"]).await?;
    assert!(
        compare.succeeded() && compare.out.trim().is_empty(),
        "adapter does not hold the committed value: {}",
        compare.all()
    );
    let shown = bench.cmd(&["equipement", &id, "show-config"]).await?;
    assert!(shown.all().contains(&value), "copy lacks the value");
    let after = annex(bench.server()?, &did)?.ok_or("fingerprint annex missing")?;
    assert_ne!(
        before, after,
        "fingerprint annex not refreshed by the commit"
    );
    // Commit refused by the adapter on the second device: the transaction fails, nothing changes.
    let id2 = bench.specs.get(1).ok_or("no second spec")?.device.clone();
    let synced = bench.cmd(&["equipement", &id2, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let value2 = random_hex(4)?;
    let set2 = format!("/adapt-test:system/description={value2}");
    let failed = bench
        .cmd(&[
            "transaction",
            "appliquer",
            "--equipement",
            &id2,
            "--set",
            &set2,
            "--message",
            "wp1111t",
            "--auteur",
            "tester",
        ])
        .await?;
    assert!(!failed.succeeded(), "refused commit reported as success");
    let compare = bench.cmd(&["equipement", &id2, "compare-config"]).await?;
    assert!(
        compare.succeeded() && compare.out.trim().is_empty(),
        "adapter or copy changed by a refused commit: {}",
        compare.all()
    );
    let shown = bench.cmd(&["equipement", &id2, "show-config"]).await?;
    assert!(!shown.all().contains(&value2), "copy holds a refused value");
    Ok(())
}

// ------------------------------------------------------------------ cluster

struct NoTasks;

impl LeaderTasks for NoTasks {
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>
    {
        Box::pin(async { Ok(ResumptionReport::default()) })
    }

    fn start(
        &self,
        _term: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskErrorCategory>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

struct NoAlarms;

impl ClusterAlarmSignal for NoAlarms {
    fn raise(&self, _alarm_type: &'static str, _node: Option<u64>, _text: &str) {}

    fn erase(&self, _alarm_type: &'static str, _node: Option<u64>) {}
}

fn certificate() -> R<NodeCertificates> {
    let key = rcgen::KeyPair::generate()?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    let cert = params.self_signed(&key)?;
    let pem = cert.pem();
    Ok(NodeCertificates::from_pem(
        pem.as_bytes(),
        pem.as_bytes(),
        key.serialize_pem().as_bytes(),
    )?)
}

async fn three_nodes() -> R<Vec<ClusterNode>> {
    let mut addresses = Vec::new();
    for _ in 0..3 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        addresses.push(listener.local_addr()?.to_string());
    }
    let pairs: Vec<PairConfigure> = addresses
        .iter()
        .enumerate()
        .map(|(index, address)| PairConfigure {
            id: index as u64 + 1,
            address: address.clone(),
            name: format!("noeud-{}", index + 1),
        })
        .collect();
    let certificates = certificate()?;
    let name = format!("grappe-wp1111t-{}", random_hex(3)?);
    let mut nodes = Vec::new();
    for (index, address) in addresses.iter().enumerate() {
        let store = Arc::new(nos_store::engine::Store::in_memory()?);
        let config = ConfigNode {
            cluster: ConfigCluster {
                cluster_name: name.clone(),
                node_id: index as u64 + 1,
                address: address.clone(),
                pairs: pairs.clone(),
                certificates: certificates.clone(),
                folder_raft: None,
                timeouts: RaftTimeouts {
                    heartbeat: Duration::from_millis(50),
                    election_min: Duration::from_millis(150),
                    election_max: Duration::from_millis(300),
                    write_timeout: Duration::from_secs(2),
                    network_timeout: Duration::from_secs(2),
                },
                log_bytes_cap: None,
            },
            max_protocol: 1,
            create: true,
        };
        let node = ClusterNode::start(config, store, Arc::new(NoTasks), Arc::new(NoAlarms)).await?;
        nodes.push(node);
    }
    Ok(nodes)
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_follower_node_refuses_adapter_writes() -> R {
    // exigence: NSO-HA-REPLICATION-02
    let bench = Bench::new(vec![Spec::new()?]).await?;
    bench.declare(0).await?;
    let id = bench.device_id(0)?;
    let nodes = three_nodes().await?;
    let leader_index = wait_until("a leader known by every node", || {
        let leader = nodes.iter().position(|n| n.status().role == Role::Leader)?;
        nodes
            .iter()
            .all(|n| n.status().leader.is_some())
            .then_some(leader)
    })
    .await?;
    let follower_index = nodes
        .iter()
        .position(|n| n.status().role != Role::Leader)
        .ok_or("no follower")?;
    let leader_address = nodes
        .get(follower_index)
        .and_then(|n| n.status().leader)
        .ok_or("leader unknown to the follower")?
        .address
        .to_string();
    let mut nodes: Vec<Option<ClusterNode>> = nodes.into_iter().map(Some).collect();
    let follower = nodes
        .get_mut(follower_index)
        .and_then(Option::take)
        .ok_or("follower missing")?;
    let leader = nodes
        .get_mut(leader_index)
        .and_then(Option::take)
        .ok_or("leader missing")?;

    let follower_core = bench.core()?;
    follower_core.attach_cluster(Arc::new(follower));
    let refusal =
        match guard(follower_core.manage_device(&identity(), DeviceRequest::SyncFrom(id.clone())))
            .await?
        {
            Ok(result) => {
                return Err(format!("follower accepted the write: {}", result.text).into());
            }
            Err(e) => format!("{e} | {e:?}"),
        };
    assert!(
        refusal.contains(&leader_address),
        "leader address missing: {refusal}"
    );
    assert!(bench.pids(0).is_empty(), "the follower launched an adapter");

    // Control: the same request on the leader goes through to the adapter.
    let leader_core = bench.core()?;
    leader_core.attach_cluster(Arc::new(leader));
    let accepted = guard(leader_core.manage_device(&identity(), DeviceRequest::SyncFrom(id)))
        .await?
        .map_err(s)?;
    assert!(accepted.succeeded, "leader sync-from: {}", accepted.text);
    assert_eq!(bench.pids(0).len(), 1);
    Ok(())
}

// ------------------------------------------------------------------ failures and shutdown

#[tokio::test(flavor = "multi_thread")]
async fn srv_adapter_crash_does_not_stop_the_server_and_the_device_reports_unreachable() -> R {
    // exigence: NSO-DEVICE-CONNECT-14
    let bench = Bench::new(vec![Spec::new()?.only_once()]).await?;
    bench.declare(0).await?;
    let id = bench.specs.first().ok_or("no spec")?.device.clone();
    let did = bench.device_id(0)?;
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let pids = bench.pids(0);
    let pid = *pids.last().ok_or("adapter was never launched")?;
    kill9(pid);
    wait_until("adapter process gone", || (!pid_alive(pid)).then_some(())).await?;
    // The adapter cannot be relaunched (the launcher exits): the call fails, the server lives.
    let failed = bench.cmd(&["equipement", &id, "check-sync"]).await?;
    assert!(
        !failed.succeeded(),
        "check-sync succeeded on a dead adapter: {}",
        failed.all()
    );
    let listing = bench.cmd(&["equipements"]).await?;
    assert!(
        listing.succeeded() && listing.all().contains(&id),
        "server no longer answers: {}",
        listing.all()
    );
    let mut found = false;
    let deadline = Instant::now() + GUARD;
    while !found && Instant::now() < deadline {
        let alarms = alarms_of(bench.server()?)?;
        found = alarms.iter().any(|alarm| {
            alarm.key.device == did
                && alarm.key.alarm_type.identity() == "connection-failure"
                && !alarm.is_erased
        });
        if !found {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert!(found, "no connection-failure alarm for the device");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_shutdown_stops_every_adapter_process() -> R {
    // exigence: BRIEF-PROD-1
    let mut bench = Bench::new(vec![Spec::new()?, Spec::new()?]).await?;
    for index in 0..2 {
        bench.declare(index).await?;
        let id = bench.specs.get(index).ok_or("no spec")?.device.clone();
        let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
        assert!(synced.succeeded(), "sync-from: {}", synced.all());
    }
    let pids = bench.all_pids();
    assert_eq!(pids.len(), 2, "one process per adapter expected: {pids:?}");
    assert!(pids.iter().all(|pid| pid_alive(*pid)));
    bench.drop_server();
    wait_until("every adapter process gone", || {
        pids.iter().all(|pid| !pid_alive(*pid)).then_some(())
    })
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ credentials, metrics, alarms

#[tokio::test(flavor = "multi_thread")]
async fn srv_credentials_come_from_environment_at_connect_and_are_never_logged() -> R {
    // exigence: BRIEF-SEC-5
    init_journal();
    let secret = env_value("CARGO_MANIFEST_DIR")?;
    let unset = format!("NOS_T_{}", random_hex(6)?.to_uppercase());
    let good = Spec::new()?.refs("{ user: CARGO_PKG_NAME, password: CARGO_MANIFEST_DIR }");
    let bad = Spec::new()?.refs(&format!("{{ password: {unset} }}"));
    let bench = Bench::new(vec![good, bad]).await?;
    // Nothing is read at boot or at declaration.
    bench.declare(0).await?;
    bench.declare(1).await?;
    assert!(
        bench.all_pids().is_empty(),
        "adapter launched before first use"
    );
    let mut outputs = String::new();
    let id = bench.specs.first().ok_or("no spec")?.device.clone();
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    outputs.push_str(&synced.all());
    // The variable of the second device is read when the connection is made, and only then.
    let id2 = bench.specs.get(1).ok_or("no second spec")?.device.clone();
    let failed = bench.cmd(&["equipement", &id2, "sync-from"]).await?;
    assert!(
        !failed.succeeded(),
        "unset variable accepted: {}",
        failed.all()
    );
    assert!(
        failed.all().contains(&unset),
        "variable name not reported: {}",
        failed.all()
    );
    outputs.push_str(&failed.all());
    for command in ["show-config", "check-sync", "compare-config"] {
        outputs.push_str(&bench.cmd(&["equipement", &id, command]).await?.all());
    }
    assert!(!outputs.contains(&secret), "secret in a command output");
    let log = journal();
    assert!(!log.contains(&secret), "secret in the journal");
    Ok(())
}

fn metric_value(text: &str, name: &str, package: &str) -> Option<f64> {
    let label = format!("adapter=\"{package}\"");
    text.lines()
        .filter(|line| line.starts_with(name) && line.contains(&label))
        .filter_map(|line| line.rsplit_once(' ')?.1.parse::<f64>().ok())
        .next()
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_adapter_status_is_exposed_in_the_server_metrics() -> R {
    // exigence: BRIEF-SIG-4
    let mut bench = Bench::new(vec![Spec::new()?]).await?;
    bench.declare(0).await?;
    let spec = bench.specs.first().ok_or("no spec")?.clone();
    let synced = bench
        .cmd(&["equipement", &spec.device, "sync-from"])
        .await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    bench
        .change_out_of_band(0, &format!("oob{}", random_hex(4)?))
        .await?;
    let file = bench.root.join("metrics.prom");
    let deadline = Instant::now() + GUARD;
    let mut text = String::new();
    let mut restarts = None;
    while Instant::now() < deadline {
        nos_server::observability::write_metrics(&file).map_err(s)?;
        text = std::fs::read_to_string(&file)?;
        restarts = metric_value(&text, "nos_adapter_restarts_total", &spec.pkg);
        if restarts.is_some_and(|value| value >= 1.0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        restarts.is_some_and(|value| value >= 1.0),
        "restart not counted for {}: {text}",
        spec.pkg
    );
    for name in [
        "nos_adapter_lost_streams_total",
        "nos_adapter_dropped_notifications_total",
    ] {
        assert!(
            metric_value(&text, name, &spec.pkg).is_some(),
            "{name} missing for {}: {text}",
            spec.pkg
        );
    }
    assert!(
        !text.contains(&bench.root.to_string_lossy().into_owned()),
        "a path leaked in the metrics"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn srv_adapter_notifications_raise_device_alarms() -> R {
    // exigence: NSO-OPS-ALARME-17
    let marker = format!("alarm-{}", random_hex(6)?);
    let probe = Spec::new()?;
    // The notification fires some time after the stream is opened, so that the device is known
    // to the server by then; the wait itself is on the alarm table.
    let spec = probe.alarm_after(1500, &marker);
    let bench = Bench::new(vec![spec]).await?;
    bench.declare(0).await?;
    let did = bench.device_id(0)?;
    let id = bench.specs.first().ok_or("no spec")?.device.clone();
    let synced = bench.cmd(&["equipement", &id, "sync-from"]).await?;
    assert!(synced.succeeded(), "sync-from: {}", synced.all());
    let alarm = wait_until("the alarm raised by the notification", || {
        alarms_of(bench.server().ok()?)
            .ok()?
            .into_iter()
            .find(|alarm| alarm.key.device == did && alarm.last_text.contains(&marker))
    })
    .await?;
    assert!(!alarm.is_erased, "the alarm is cleared");
    assert!(!alarm.history_log.is_empty(), "the alarm has no history");
    Ok(())
}
