//! Locked acceptance tests (WP1126T): the built-in CLI adapter (`runtime: builtin`, `kind: cli`)
//! of `nos-adapter`. It drives a device in CLI through the declarative generic plugin
//! (`GenericCliPlugin`, WP1124) over SSH or Telnet (WP1125).
//!
//! The adapter is reached through `nos_adapter::builtin::create(BuiltinKind::Cli)` (and, for the
//! package test, through the supervisor). The device is the CLI simulator of the testkit
//! (`nos_testkit::sim_cli`) on the loopback interface: its journal (the lines it received after the
//! login, never a password) is the independent oracle for what the adapter really sent. The model,
//! the commands and the device texts are invented: no vendor syntax. Every credential, name and
//! value is drawn at random at run time.
//!
//! Conventions chosen by these tests where the contract leaves room (also listed in the report):
//! - `settings` of the profile: `declaration_file` (path of the YAML declaration), `yang_dir` (path
//!   of the directory holding the `.yang` model), `transport` (`ssh`, the default, or `telnet`),
//!   `allow_telnet` (`true` is required for Telnet) and optional `actions`. Secrets: the user name
//!   of `Credentials`, `password` and the optional secondary `enable_password`;
//! - the declaration is registered under its own `name`; `describe().adapter_name` contains it once a
//!   device is connected; two devices may share one declaration;
//! - the displayed plan (`PreparedPlan::plan`) holds every line in send order: `enter_config`, the
//!   commands of `compute_commands`, the `validate` and `commit` lines, `exit_config`; the number of
//!   steps applied by `commit` is the number of lines actually sent;
//! - the adapter leaves the user mode with `enable` (answering the secondary password if asked) at the
//!   start of each session;
//! - `Change.path` is an instance path (`/example-cli-device:routes/route[prefix='p']`), `value_json`
//!   an RFC 7951 value; `Change.op` is `Create` here;
//! - the configuration is read with the `show` rules whose node is configuration data; `get_state`
//!   runs the `show` rules of the requested `config false` nodes; the fingerprint is the SHA-256
//!   of the normalized text of the configuration `show` outputs (`CliDeclaration::fingerprint_text`);
//! - an action is declared in `settings.actions`: `{"/module:name": {command, inputs: {name: regex},
//!   output: regex}}`; its input is `{"module:input": {...}}` and its output `{"module:output": {...}}`
//!   built from the named groups of `output`;
//! - rollback follows the declaration: native commit when `commit` lines are declared, inverse
//!   commands when a rule has `inverse`, none otherwise;
//! - the simulator refuses any line starting with `show ` in configuration mode: a leaf whose create
//!   template starts with `show` (the leaf `probe`) is how a plan line fails on purpose;
//! - the Telnet and SSH simulators are the same state machine; the host key fingerprint of the SSH
//!   simulator is given as the profile `host_fingerprint`.
//!
//! Waits are on events with a wide guard delay, never on a measured duration.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Debug;
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::Duration;

use nos_adapter::backend::{
    AdapterBackend, Change, ChangeOp, CommitOutcome, ConnectionTarget, FingerprintKind,
    PreparedPlan, RollbackStrategy,
};
use nos_adapter::builtin;
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::{AdapterEffect, AdapterError};
use nos_adapter::package::{AdapterCatalog, BuiltinKind, RuntimeSpec};
use nos_adapter::supervisor::{AdapterStatus, AdapterSupervisor, SupervisorConfig};
use nos_connect::generic_cli::CliDeclaration;
use nos_connect::generic_cli_plugin::GenericCliPlugin;
use nos_connect::plugin_cli::{CliPluginRegistry, PluginCli};
use nos_data::diff::{Difference, diff};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_testkit::sim_cli::{
    SimCli, SimCliConfig, SimCliHandle, SimCliTransportMode, SimulatedFailure,
};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use serde_json::{Value, json};
use tracing_subscriber::layer::SubscriberExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);

const MODEL: &str = r#"
module example-cli-device {
  yang-version 1.1;
  namespace "urn:example:cli-device";
  prefix ecd;
  container system {
    leaf hostname { type string; }
    leaf enable-secret { type string; }
    leaf probe { type string; }
    leaf banner { type string; }
    leaf rack-id { type uint8; }
    leaf software-version { type string; }
  }
  container routes {
    list route {
      key prefix;
      leaf prefix { type string; }
      leaf via { type string; }
    }
  }
  container system-state {
    config false;
    leaf uptime { type uint32; }
  }
}
"#;

// ------------------------------------------------------------------ helpers

/// `n` random bytes rendered in lowercase hexadecimal (system random source).
fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Awaits `fut` with the guard delay, so a hang becomes a failure.
async fn guard<F: Future>(fut: F) -> R<F::Output> {
    tokio::time::timeout(GUARD, fut)
        .await
        .map_err(|_| "guard delay elapsed".into())
}

/// Turns any debuggable error into a boxed one.
fn dbg<T, E: Debug>(result: Result<T, E>) -> R<T> {
    result.map_err(|e| format!("{e:?}").into())
}

/// The error of a result whose success type is not `Debug`.
fn err_of<T>(result: Result<T, AdapterError>) -> R<AdapterError> {
    match result {
        Ok(_) => Err("expected an error, got success".into()),
        Err(e) => Ok(e),
    }
}

fn tx_id() -> R<String> {
    Ok(format!("tx-{}", random_hex(6)?))
}

fn find_key<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map
            .get(key)
            .or_else(|| map.values().find_map(|child| find_key(child, key))),
        Value::Array(items) => items.iter().find_map(|child| find_key(child, key)),
        _ => None,
    }
}

/// A JSON scalar as text (`7` and `"7"` both give `7`).
fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn change(path: String, value: String, order: u32) -> Change {
    Change {
        path,
        op: ChangeOp::Create,
        value_json: value,
        order,
    }
}

/// Creation of a route entry.
fn route(prefix: &str, via: &str, order: u32) -> Change {
    change(
        format!("/example-cli-device:routes/route[prefix='{prefix}']"),
        json!({ "prefix": prefix, "via": via }).to_string(),
        order,
    )
}

/// Creation of a leaf of the `system` container.
fn leaf(name: &str, value: &str, order: u32) -> Change {
    change(
        format!("/example-cli-device:system/{name}"),
        json!(value).to_string(),
        order,
    )
}

/// Position of the contiguous `block` in `journal`.
fn find_block(journal: &[String], block: &[String]) -> Option<usize> {
    if block.is_empty() {
        return None;
    }
    journal.windows(block.len()).position(|w| w == block)
}

fn count_of(journal: &[String], line: &str) -> usize {
    journal.iter().filter(|l| l.as_str() == line).count()
}

async fn journal(lab: &Lab) -> Vec<String> {
    lab.sim.log().await
}

// ------------------------------------------------------------------ log capture

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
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

/// Installs the global subscriber that records the `nos_adapter` and `nos_connect` events.
fn init_logs() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(log_buffer().clone())
                    .with_ansi(false),
            )
            .with(
                tracing_subscriber::filter::Targets::new()
                    .with_target("nos_adapter", tracing::Level::TRACE)
                    .with_target("nos_connect", tracing::Level::TRACE),
            );
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

fn logs() -> String {
    String::from_utf8_lossy(
        &log_buffer()
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
    .into_owned()
}

// ------------------------------------------------------------------ the declaration

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rollback {
    /// Rules with `inverse` templates, no native commit.
    Inverse,
    /// `validate`, `commit` and `abort` lines.
    Native,
    /// Neither.
    Nothing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    Ssh,
    Telnet,
}

/// What a test asks of a simulated device and of its declaration.
#[derive(Debug, Clone)]
struct Spec {
    rollback: Rollback,
    /// Show rules of the declaration: `run`, `state`, `rack`, `version`.
    shows: Vec<&'static str>,
    timeout_ms: u64,
    wire: Wire,
    allow_telnet: bool,
    enable_password: Option<String>,
    /// Scripted outputs of the simulator (`command` to text).
    scripted: Vec<(String, String)>,
    uptime: String,
    actions: Option<Value>,
}

impl Spec {
    fn new(rollback: Rollback) -> Self {
        Self {
            rollback,
            shows: vec!["run", "state"],
            timeout_ms: 20_000,
            wire: Wire::Ssh,
            allow_telnet: false,
            enable_password: None,
            scripted: Vec::new(),
            uptime: "4242".to_owned(),
            actions: None,
        }
    }
}

const SHOW_RUN: &str = r#"
  - path: /example-cli-device:system/hostname
    command: "show running-config"
    parser:
      type: fsm
      template: |
        Value Required HOSTNAME (\S+)

        Start
          ^hostname ${HOSTNAME} -> Record Start
  - path: /example-cli-device:routes/route
    command: "show running-config"
    parser:
      type: fsm
      template: |
        Value Required PREFIX (\S+)
        Value Required VIA (\S+)

        Start
          ^ip route ${PREFIX} ${VIA} -> Record Start
"#;

const SHOW_STATE: &str = r#"
  - path: /example-cli-device:system-state
    command: "show system-state"
    parser: { type: regex_lines, pattern: '^uptime (?P<uptime>\d+)$' }
"#;

const SHOW_RACK: &str = r#"
  - path: /example-cli-device:system/rack-id
    command: "show rack-id"
    parser: { type: regex_lines, pattern: '^rack-id (?P<rack_id>\d+)$', leaf: rack-id }
"#;

const SHOW_VERSION: &str = r#"
  - path: /example-cli-device:system/software-version
    command: "show version-info"
    parser: { type: regex_lines, pattern: '^version (?P<v>\S+)$', leaf: software-version }
"#;

/// The YAML declaration of the invented CLI.
fn declaration_text(name: &str, spec: &Spec) -> String {
    let (modes, inverse) = match spec.rollback {
        Rollback::Native => (
            r#"{ enter_config: ["configure terminal"], exit_config: ["end"], validate: ["validate"], commit: ["commit"], abort: ["abort"] }"#,
            false,
        ),
        Rollback::Inverse => (
            r#"{ enter_config: ["configure terminal"], exit_config: ["end"], validate: [], commit: [], abort: [] }"#,
            true,
        ),
        Rollback::Nothing => (
            r#"{ enter_config: ["configure terminal"], exit_config: ["end"], validate: [], commit: [], abort: [] }"#,
            false,
        ),
    };
    let inv = |create: &str, delete: &str| -> String {
        if inverse {
            format!("    inverse: {{ create: [{create}], delete: [{delete}] }}\n")
        } else {
            String::new()
        }
    };
    let mut out = format!(
        "name: {name}\n\
         prompts: {{ user: '^\\S+>\\s?$', privileged: '^\\S+#\\s?$', config: '^\\S+\\(config[^)]*\\)#\\s?$' }}\n\
         modes: {modes}\n\
         errors: ['^% Invalid', '^ERROR:']\n\
         ignore: ['^! Last configuration change.*$', '^Uptime: \\d+ days$']\n\
         command_timeout_ms: {}\n\
         show:\n",
        spec.timeout_ms
    );
    for show in &spec.shows {
        out.push_str(match *show {
            "run" => SHOW_RUN,
            "state" => SHOW_STATE,
            "rack" => SHOW_RACK,
            _ => SHOW_VERSION,
        });
    }
    out.push_str("config:\n");
    out.push_str(
        "  - path: /example-cli-device:routes/route\n    key: prefix\n    create: [\"ip route {prefix} {via}\"]\n    delete: [\"no ip route {prefix}\"]\n",
    );
    out.push_str(&inv(
        "\"no ip route {prefix}\"",
        "\"ip route {prefix} {via}\"",
    ));
    out.push_str("    depends_on: []\n");
    out.push_str(
        "  - path: /example-cli-device:system/hostname\n    create: [\"hostname {value}\"]\n    delete: [\"no hostname\"]\n",
    );
    out.push_str(&inv("\"no hostname {value}\"", "\"hostname {value}\""));
    out.push_str("    depends_on: [\"/example-cli-device:routes/route\"]\n");
    out.push_str(
        "  - path: /example-cli-device:system/probe\n    create: [\"show probe {value}\"]\n    delete: []\n",
    );
    out.push_str(&inv("\"no show probe {value}\"", ""));
    out.push_str("    depends_on: [\"/example-cli-device:system/hostname\"]\n");
    out.push_str(
        "  - path: /example-cli-device:system/banner\n    create: [\"banner-line {value}\"]\n    delete: []\n",
    );
    out.push_str(&inv("\"no banner-line {value}\"", ""));
    out.push_str("    depends_on: [\"/example-cli-device:system/probe\"]\n");
    out.push_str(
        "  - path: /example-cli-device:system/enable-secret\n    create: [\"enable secret {value}\"]\n    delete: [\"no enable secret\"]\n",
    );
    out.push_str(&inv("\"no enable secret\"", "\"enable secret {value}\""));
    out.push_str("    depends_on: []\n");
    out.push_str("leaves: { /example-cli-device:system/enable-secret: { sensitive: true } }\n");
    out
}

// ------------------------------------------------------------------ the simulated device

/// A temporary directory (mode `0700`) removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> R<Arc<Self>> {
        let root = std::env::temp_dir().join(format!("nscli{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Arc::new(Self(root)))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_model(dir: &Path) -> R<PathBuf> {
    let yang = dir.join("yang");
    std::fs::create_dir_all(&yang)?;
    std::fs::write(yang.join("example-cli-device.yang"), MODEL)?;
    Ok(yang)
}

/// A running simulator plus the declaration files and credentials the profile needs.
struct Lab {
    sim: SimCliHandle,
    dir: Arc<TempDir>,
    name: String,
    device: String,
    user: String,
    password: String,
    spec: Spec,
    decl: String,
}

impl Lab {
    async fn start(spec: Spec) -> R<Self> {
        let dir = TempDir::new()?;
        let name = format!("cli-{}", random_hex(4)?);
        let decl = declaration_text(&name, &spec);
        write_model(&dir.0)?;
        std::fs::write(dir.0.join("cli.yaml"), &decl)?;
        Self::launch(spec, dir, name, decl).await
    }

    /// A second simulator sharing the declaration files (and name) of `self`.
    async fn another(&self, spec: Spec) -> R<Self> {
        Self::launch(
            spec,
            Arc::clone(&self.dir),
            self.name.clone(),
            self.decl.clone(),
        )
        .await
    }

    async fn launch(spec: Spec, dir: Arc<TempDir>, name: String, decl: String) -> R<Self> {
        let device = format!("dev-{}", random_hex(3)?);
        let user = format!("user-{}", random_hex(3)?);
        let password = format!("pw-{}", random_hex(8)?);
        let mut outputs = BTreeMap::new();
        outputs.insert(
            "show system-state".to_owned(),
            format!("uptime {}", spec.uptime),
        );
        for (command, text) in &spec.scripted {
            outputs.insert(command.clone(), text.clone());
        }
        if let Some(enable) = &spec.enable_password {
            outputs.insert("!enable-password".to_owned(), enable.clone());
        }
        let sim = SimCli::start(SimCliConfig {
            name: device.clone(),
            mode: match spec.wire {
                Wire::Ssh => SimCliTransportMode::Ssh,
                Wire::Telnet => SimCliTransportMode::Telnet,
            },
            show_outputs: outputs,
            username: user.clone(),
            password: password.clone(),
            ..SimCliConfig::default()
        })
        .await?;
        Ok(Self {
            sim,
            dir,
            name,
            device,
            user,
            password,
            spec,
            decl,
        })
    }

    fn settings_at(&self, declaration: &Path, yang: &Path) -> Value {
        let mut settings = json!({
            "declaration_file": declaration.to_string_lossy(),
            "yang_dir": yang.to_string_lossy(),
            "transport": match self.spec.wire { Wire::Ssh => "ssh", Wire::Telnet => "telnet" },
            "allow_telnet": self.spec.allow_telnet,
        });
        if let Some(actions) = &self.spec.actions {
            settings["actions"] = actions.clone();
        }
        settings
    }

    fn settings(&self) -> Value {
        self.settings_at(&self.dir.0.join("cli.yaml"), &self.dir.0.join("yang"))
    }

    fn target(&self, settings: &Value) -> ConnectionTarget {
        ConnectionTarget {
            device: self.device.clone(),
            address: "127.0.0.1".to_owned(),
            port: self.sim.address().port(),
            settings_json: settings.to_string(),
            host_fingerprint: match self.spec.wire {
                Wire::Ssh => Some(self.sim.host_key_fingerprint().to_owned()),
                Wire::Telnet => None,
            },
        }
    }

    fn credentials_with(&self, enable: Option<&str>) -> Credentials {
        let mut credentials = Credentials::with_username(self.user.clone());
        credentials.insert_secret("password", self.password.clone().into_bytes());
        if let Some(enable) = enable {
            credentials.insert_secret("enable_password", enable.as_bytes().to_vec());
        }
        credentials
    }

    fn credentials(&self) -> Credentials {
        self.credentials_with(self.spec.enable_password.as_deref())
    }

    /// A fresh backend connected to this device.
    async fn open(&self) -> R<Arc<dyn AdapterBackend>> {
        let backend = builtin::create(BuiltinKind::Cli)?;
        guard(backend.connect(&self.target(&self.settings()), &self.credentials())).await??;
        Ok(backend)
    }

    fn plugin(&self) -> R<GenericCliPlugin> {
        let declaration = dbg(CliDeclaration::from_yaml(&self.decl))?;
        Ok(GenericCliPlugin::from_declaration(declaration, Vec::new()))
    }

    /// The configuration of the device as the adapter returns it.
    async fn config(&self, backend: &Arc<dyn AdapterBackend>) -> R<Value> {
        let text = guard(backend.get_config(&self.device, &[])).await??;
        Ok(serde_json::from_str(&text)?)
    }
}

fn context() -> R<Arc<YangContext>> {
    let builder = dbg(ContextBuilder::new().add_module_text(MODEL, FormatSource::Yang))?;
    Ok(Arc::new(dbg(builder.compile())?))
}

fn dpath(text: &str) -> R<DataPath> {
    dbg(DataPath::parse(text))
}

/// A tree of the invented model with the given routes and `system` leaves.
fn tree(routes: &[(&str, &str)], leaves: &[(&str, &str)]) -> R<DataTree> {
    let mut tree = DataTree::new(context()?);
    for (prefix, via) in routes {
        let entry = format!("/example-cli-device:routes/route[prefix='{prefix}']");
        dbg(tree.create(&dpath(&entry)?))?;
        dbg(tree.define_text(&dpath(&format!("{entry}/via"))?, via))?;
    }
    for (name, value) in leaves {
        let path = format!("/example-cli-device:system/{name}");
        dbg(tree.define_text(&dpath(&path)?, value))?;
    }
    Ok(tree)
}

fn difference(before: &DataTree, after: &DataTree) -> R<Difference> {
    dbg(diff(before, after))
}

fn plan_texts(plan: &PreparedPlan) -> Vec<String> {
    plan.plan
        .iter()
        .map(|step| step.display_text().to_owned())
        .collect()
}

/// `prepare` (real or dry run); the transaction id and the plan.
async fn prepare(
    backend: &Arc<dyn AdapterBackend>,
    device: &str,
    changes: &[Change],
    dry_run: bool,
) -> R<(String, PreparedPlan)> {
    let tx = tx_id()?;
    let plan = guard(backend.prepare(device, &tx, changes, None, dry_run)).await??;
    Ok((tx, plan))
}

/// `commit`; a failed commit is followed by an abort.
async fn commit(
    backend: &Arc<dyn AdapterBackend>,
    device: &str,
    tx: &str,
    plan: &PreparedPlan,
) -> R<Result<CommitOutcome, AdapterError>> {
    let result = guard(backend.commit(device, tx, &plan.token)).await?;
    if result.is_err() {
        let _ = guard(backend.abort(device, tx, &plan.token)).await;
    }
    Ok(result)
}

/// `prepare` then `commit`.
async fn apply(
    backend: &Arc<dyn AdapterBackend>,
    device: &str,
    changes: &[Change],
) -> R<Result<CommitOutcome, AdapterError>> {
    let (tx, plan) = prepare(backend, device, changes, false).await?;
    commit(backend, device, &tx, &plan).await
}

// ------------------------------------------------------------------ reading, registry

// exigence: NSO-DEVICE-ARBRE-09
#[tokio::test]
async fn cli_plugin_reads_the_config_from_the_simulator_into_a_validated_tree() -> R {
    let host = format!("host-{}", random_hex(3)?);
    let prefix = format!("p{}", random_hex(3)?);
    let via = format!("v{}", random_hex(3)?);
    let spec = Spec {
        shows: vec!["run", "state", "rack"],
        scripted: vec![("show rack-id".to_owned(), "rack-id 7".to_owned())],
        ..Spec::new(Rollback::Inverse)
    };
    let lab = Lab::start(spec).await?;
    let backend = lab.open().await?;
    guard(apply(
        &backend,
        &lab.device,
        &[route(&prefix, &via, 0), leaf("hostname", &host, 1)],
    ))
    .await???;

    let config = lab.config(&backend).await?;
    assert_eq!(find_key(&config, "hostname").map(scalar), Some(host));
    assert_eq!(find_key(&config, "prefix").map(scalar), Some(prefix));
    assert_eq!(find_key(&config, "via").map(scalar), Some(via));
    assert_eq!(
        find_key(&config, "rack-id").map(scalar),
        Some("7".to_owned())
    );
    assert!(
        find_key(&config, "uptime").is_none(),
        "state data in the config: {config}"
    );

    // A value outside the type of the leaf (uint8) never becomes a tree.
    let invalid = Spec {
        shows: vec!["run", "state", "rack"],
        scripted: vec![("show rack-id".to_owned(), "rack-id 3000".to_owned())],
        ..Spec::new(Rollback::Inverse)
    };
    let bad = Lab::start(invalid).await?;
    if let Ok(backend) = bad.open().await {
        let text = guard(backend.get_config(&bad.device, &[])).await?;
        assert!(text.is_err(), "an invalid value must be refused: {text:?}");
    }
    Ok(())
}

// exigence: BRIEF-PROD-2
#[tokio::test]
async fn cli_plugin_is_registered_in_the_plugin_registry_under_the_declaration_name() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    // The registry of the core knows the plugin built from the same declaration under its name.
    let mut registry = CliPluginRegistry::new();
    registry.record(Arc::new(lab.plugin()?))?;
    assert_eq!(registry.names(), vec![lab.name.as_str()]);

    let backend = lab.open().await?;
    let caps = guard(backend.describe()).await??;
    assert!(
        caps.adapter_name.contains(&lab.name),
        "adapter name {:?} lacks the declaration name {}",
        caps.adapter_name,
        lab.name
    );

    // A second device built on the same declaration does not collide with the first.
    let second = lab.another(Spec::new(Rollback::Inverse)).await?;
    guard(backend.connect(&second.target(&second.settings()), &second.credentials())).await??;
    assert_eq!(guard(backend.ping()).await??.devices_connected, 2);
    guard(backend.get_config(&second.device, &[])).await??;
    guard(backend.get_config(&lab.device, &[])).await??;

    // A declaration that does not exist is refused before anything is sent.
    let third = lab.another(Spec::new(Rollback::Inverse)).await?;
    let missing = json!({
        "declaration_file": lab.dir.0.join("absent.yaml").to_string_lossy(),
        "yang_dir": lab.dir.0.join("yang").to_string_lossy(),
        "transport": "ssh",
        "allow_telnet": false,
    });
    let result = guard(backend.connect(&third.target(&missing), &third.credentials())).await?;
    assert!(result.is_err());
    assert!(journal(&third).await.is_empty());
    Ok(())
}

// ------------------------------------------------------------------ plan and apply

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn cli_commands_computed_from_a_diff_equal_the_displayed_plan() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    let (prefix, via, host) = (
        format!("p{}", random_hex(3)?),
        format!("v{}", random_hex(3)?),
        format!("h{}", random_hex(3)?),
    );
    let (tx, plan) = prepare(
        &backend,
        &lab.device,
        &[route(&prefix, &via, 0), leaf("hostname", &host, 1)],
        false,
    )
    .await?;

    let plugin = lab.plugin()?;
    let wanted = difference(
        &tree(&[], &[])?,
        &tree(&[(&prefix, &via)], &[("hostname", &host)])?,
    )?;
    let commands = dbg(plugin.compute_commands(&wanted))?;
    assert!(
        commands.contains(&format!("ip route {prefix} {via}")),
        "{commands:?}"
    );
    assert!(
        commands.contains(&format!("hostname {host}")),
        "{commands:?}"
    );
    let caps = plugin.capabilities();
    let mut expected = caps.enter_config.clone();
    expected.extend(commands);
    expected.extend(caps.validate.clone());
    expected.extend(caps.exit_config.clone());
    assert_eq!(plan_texts(&plan), expected);
    assert!(!plan.nothing_to_do);
    guard(backend.abort(&lab.device, &tx, &plan.token)).await??;
    Ok(())
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn cli_apply_sends_exactly_the_plan_lines_and_nothing_else() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    let (prefix, via, host) = (
        format!("p{}", random_hex(3)?),
        format!("v{}", random_hex(3)?),
        format!("h{}", random_hex(3)?),
    );
    let (tx, plan) = prepare(
        &backend,
        &lab.device,
        &[route(&prefix, &via, 0), leaf("hostname", &host, 1)],
        false,
    )
    .await?;
    let shown = plan_texts(&plan);
    assert_eq!(
        shown.first().map(String::as_str),
        Some("configure terminal")
    );
    assert_eq!(shown.last().map(String::as_str), Some("end"));
    guard(backend.commit(&lab.device, &tx, &plan.token)).await??;

    let sent = journal(&lab).await;
    let at = find_block(&sent, &shown)
        .ok_or_else(|| format!("the plan is not one block of the journal: {sent:?}"))?;
    assert_eq!(
        sent.iter()
            .skip(at + shown.len())
            .filter(|l| *l == "configure terminal")
            .count(),
        0,
        "no second configuration session: {sent:?}"
    );
    assert_eq!(count_of(&sent, "configure terminal"), 1, "{sent:?}");
    // The device holds exactly the commands of the plan.
    let wanted: Vec<String> = shown
        .iter()
        .filter(|l| *l != "configure terminal" && *l != "end")
        .cloned()
        .collect();
    assert_eq!(lab.sim.config().await, wanted);
    Ok(())
}

// ------------------------------------------------------------------ failure and rollback

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn cli_failure_on_the_nth_line_sends_inverse_commands_in_reverse_order() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    let (prefix, via) = (
        format!("p{}", random_hex(3)?),
        format!("v{}", random_hex(3)?),
    );
    let (host, probe, banner) = (
        format!("h{}", random_hex(3)?),
        format!("q{}", random_hex(3)?),
        format!("b{}", random_hex(3)?),
    );
    let changes = [
        route(&prefix, &via, 0),
        leaf("hostname", &host, 1),
        leaf("probe", &probe, 2),
        leaf("banner", &banner, 3),
    ];
    let (tx, plan) = prepare(&backend, &lab.device, &changes, false).await?;
    assert_eq!(
        plan_texts(&plan),
        vec![
            "configure terminal".to_owned(),
            format!("ip route {prefix} {via}"),
            format!("hostname {host}"),
            format!("show probe {probe}"),
            format!("banner-line {banner}"),
            "end".to_owned(),
        ]
    );
    let before = journal(&lab).await.len();
    let error = err_of(commit(&backend, &lab.device, &tx, &plan).await?)?;
    assert_eq!(error.effect(), AdapterEffect::Unchanged, "{error}");

    let sent: Vec<String> = journal(&lab).await.into_iter().skip(before).collect();
    let expected = vec![
        "configure terminal".to_owned(),
        format!("ip route {prefix} {via}"),
        format!("hostname {host}"),
        format!("show probe {probe}"),
        format!("no show probe {probe}"),
        format!("no hostname {host}"),
        format!("no ip route {prefix}"),
        "end".to_owned(),
    ];
    assert!(
        find_block(&sent, &expected).is_some(),
        "expected block {expected:?} in {sent:?}"
    );
    assert!(
        lab.sim.config().await.is_empty(),
        "the device is back to its first state"
    );
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn cli_inverse_commands_cover_only_the_lines_actually_sent() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    let (probe, banner) = (
        format!("q{}", random_hex(3)?),
        format!("b{}", random_hex(3)?),
    );
    let changes = [leaf("probe", &probe, 0), leaf("banner", &banner, 1)];
    let (tx, plan) = prepare(&backend, &lab.device, &changes, false).await?;
    assert_eq!(
        plan_texts(&plan),
        vec![
            "configure terminal".to_owned(),
            format!("show probe {probe}"),
            format!("banner-line {banner}"),
            "end".to_owned(),
        ]
    );
    let before = journal(&lab).await.len();
    let error = err_of(commit(&backend, &lab.device, &tx, &plan).await?)?;
    assert_eq!(error.effect(), AdapterEffect::Unchanged, "{error}");

    let sent: Vec<String> = journal(&lab).await.into_iter().skip(before).collect();
    let expected = vec![
        "configure terminal".to_owned(),
        format!("show probe {probe}"),
        format!("no show probe {probe}"),
        "end".to_owned(),
    ];
    assert!(
        find_block(&sent, &expected).is_some(),
        "expected block {expected:?} in {sent:?}"
    );
    assert!(
        sent.iter().all(|l| !l.contains(&banner)),
        "a line after the failure was sent, or undone: {sent:?}"
    );
    Ok(())
}

// ------------------------------------------------------------------ guarantees and modes

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn cli_declared_guarantee_follows_the_declaration() -> R {
    for (rollback, atomic, strategy) in [
        (Rollback::Native, true, RollbackStrategy::Native),
        (Rollback::Inverse, false, RollbackStrategy::InverseCommands),
        (Rollback::Nothing, false, RollbackStrategy::None),
    ] {
        let lab = Lab::start(Spec::new(rollback)).await?;
        let backend = lab.open().await?;
        let caps = guard(backend.describe()).await??;
        assert_eq!(caps.protocol_version, 1);
        assert_eq!(caps.atomic_commit, atomic, "{rollback:?}");
        assert_eq!(caps.rollback, strategy, "{rollback:?}");
        assert_eq!(caps.native_plan_language, "cli");
        assert!(caps.state_data);
        assert!(caps.max_changes_per_prepare > 0);
    }
    Ok(())
}

// exigence: NSO-DEVICE-DATASTORE-07
#[tokio::test]
async fn cli_native_commit_mode_uses_validate_commit_and_abort() -> R {
    let lab = Lab::start(Spec::new(Rollback::Native)).await?;
    let backend = lab.open().await?;

    // Success: validate and commit are lines of the displayed plan, sent before leaving.
    let (prefix, via) = (
        format!("p{}", random_hex(3)?),
        format!("v{}", random_hex(3)?),
    );
    let (tx, plan) = prepare(&backend, &lab.device, &[route(&prefix, &via, 0)], false).await?;
    let shown = plan_texts(&plan);
    assert_eq!(
        shown,
        vec![
            "configure terminal".to_owned(),
            format!("ip route {prefix} {via}"),
            "validate".to_owned(),
            "commit".to_owned(),
            "end".to_owned(),
        ]
    );
    guard(backend.commit(&lab.device, &tx, &plan.token)).await??;
    let sent = journal(&lab).await;
    assert!(find_block(&sent, &shown).is_some(), "{sent:?}");
    assert_eq!(count_of(&sent, "abort"), 0, "{sent:?}");

    // Failure before the validation: abort, never commit.
    let probe = format!("q{}", random_hex(3)?);
    let (tx, plan) = prepare(&backend, &lab.device, &[leaf("probe", &probe, 0)], false).await?;
    let before = journal(&lab).await.len();
    let error = err_of(commit(&backend, &lab.device, &tx, &plan).await?)?;
    assert_eq!(error.effect(), AdapterEffect::Unchanged, "{error}");
    let sent: Vec<String> = journal(&lab).await.into_iter().skip(before).collect();
    assert_eq!(count_of(&sent, "abort"), 1, "{sent:?}");
    assert_eq!(count_of(&sent, "commit"), 0, "{sent:?}");
    assert_eq!(count_of(&sent, "validate"), 0, "{sent:?}");
    Ok(())
}

// exigence: NSO-TXN-DRYRUN-03
#[tokio::test]
async fn cli_dry_run_prepare_returns_the_command_plan_without_applying() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    let (prefix, via, host) = (
        format!("p{}", random_hex(3)?),
        format!("v{}", random_hex(3)?),
        format!("h{}", random_hex(3)?),
    );
    let changes = [route(&prefix, &via, 0), leaf("hostname", &host, 1)];
    let (_, dry) = prepare(&backend, &lab.device, &changes, true).await?;
    let (tx, real) = prepare(&backend, &lab.device, &changes, false).await?;
    assert_eq!(
        plan_texts(&dry),
        plan_texts(&real),
        "the dry run shows the real plan"
    );
    assert!(plan_texts(&dry).contains(&format!("ip route {prefix} {via}")));

    // Nothing of the plan reached the device, not even the entry in configuration mode.
    let sent = journal(&lab).await;
    assert_eq!(count_of(&sent, "configure terminal"), 0, "{sent:?}");
    assert!(
        sent.iter()
            .all(|l| !l.contains(&prefix) && !l.contains(&host)),
        "{sent:?}"
    );
    assert!(lab.sim.config().await.is_empty());

    // The real preparation is still applicable after the dry run.
    guard(backend.commit(&lab.device, &tx, &real.token)).await??;
    assert_eq!(count_of(&journal(&lab).await, "configure terminal"), 1);
    Ok(())
}

// ------------------------------------------------------------------ fingerprint, state, actions

// exigence: NSO-DEVICE-CHECKSYNC-07
#[tokio::test]
async fn cli_fingerprint_hashes_the_normalized_config_ignoring_volatile_lines() -> R {
    let version = random_hex(3)?;
    let other = random_hex(3)?;
    let make = |days: u32, version: &str| Spec {
        shows: vec!["version"],
        scripted: vec![(
            "show version-info".to_owned(),
            format!("Uptime: {days} days\nversion {version}"),
        )],
        ..Spec::new(Rollback::Inverse)
    };
    let first = Lab::start(make(3, &version)).await?;
    let second = Lab::start(make(41, &version)).await?;
    let third = Lab::start(make(3, &other)).await?;

    let backend = first.open().await?;
    let caps = guard(backend.describe()).await??;
    assert_eq!(caps.fingerprint, FingerprintKind::HashOfConfig);
    let a = guard(backend.fingerprint(&first.device)).await??;
    assert_eq!(a.kind, FingerprintKind::HashOfConfig);
    let expected = dbg(CliDeclaration::from_yaml(&first.decl))?
        .fingerprint_text(&format!("Uptime: 3 days\nversion {version}"));
    assert!(a.value.contains(&expected), "{} lacks {expected}", a.value);

    // Only the volatile line differs: same fingerprint. The content differs: another one.
    let b = guard(second.open().await?.fingerprint(&second.device)).await??;
    let c = guard(third.open().await?.fingerprint(&third.device)).await??;
    assert_eq!(
        a.value, b.value,
        "volatile lines must not change the fingerprint"
    );
    assert_ne!(
        a.value, c.value,
        "a real change must change the fingerprint"
    );
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn cli_get_state_runs_the_declared_state_commands() -> R {
    let uptime = 1000 + u32::from(u16::from_str_radix(&random_hex(2)?, 16)?);
    let lab = Lab::start(Spec {
        uptime: uptime.to_string(),
        ..Spec::new(Rollback::Inverse)
    })
    .await?;
    let backend = lab.open().await?;
    let paths = vec!["/example-cli-device:system-state".to_owned()];
    let text = guard(backend.get_state(&lab.device, &paths)).await??;
    let state: Value = serde_json::from_str(&text)?;
    assert_eq!(
        find_key(&state, "uptime").map(scalar),
        Some(uptime.to_string()),
        "{text}"
    );
    assert!(
        journal(&lab)
            .await
            .contains(&"show system-state".to_owned())
    );

    // The state is not configuration.
    let config = guard(backend.get_config(&lab.device, &[])).await??;
    assert!(!config.contains("uptime"), "{config}");

    // A value outside the type never becomes a tree.
    let invalid = Lab::start(Spec {
        uptime: "99999999999".to_owned(),
        ..Spec::new(Rollback::Inverse)
    })
    .await?;
    if let Ok(backend) = invalid.open().await {
        let result = guard(backend.get_state(&invalid.device, &paths)).await?;
        assert!(result.is_err(), "{result:?}");
    }
    Ok(())
}

// exigence: NSO-DEVICE-ACTION-03
#[tokio::test]
async fn cli_actions_run_declared_commands_with_validated_arguments() -> R {
    let interface = format!("eth-{}", random_hex(3)?);
    let cleared = 10 + u32::from(u8::from_str_radix(&random_hex(1)?, 16)?);
    let command = format!("clear counters {interface}");
    let actions = json!({
        "/example-cli-device:clear-counters": {
            "command": "clear counters {interface}",
            "inputs": { "interface": "^[a-z0-9-]{1,32}$" },
            "output": "^(?P<cleared>\\d+) counters cleared$"
        }
    });
    let lab = Lab::start(Spec {
        scripted: vec![(command.clone(), format!("{cleared} counters cleared"))],
        actions: Some(actions),
        ..Spec::new(Rollback::Inverse)
    })
    .await?;
    let backend = lab.open().await?;
    let path = "/example-cli-device:clear-counters";

    let input = json!({ "example-cli-device:input": { "interface": interface } }).to_string();
    let output = guard(backend.action(&lab.device, path, &input)).await??;
    let value: Value = serde_json::from_str(&output)?;
    assert_eq!(
        find_key(&value, "cleared").map(scalar),
        Some(cleared.to_string()),
        "{output}"
    );
    assert_eq!(count_of(&journal(&lab).await, &command), 1);

    // Refused before anything is sent: forbidden characters, missing or extra argument, unknown action.
    let before = journal(&lab).await;
    for bad in [
        json!({ "example-cli-device:input": { "interface": "eth0; reload" } }),
        json!({ "example-cli-device:input": { "interface": "eth0\nreload" } }),
        json!({ "example-cli-device:input": {} }),
        json!({ "example-cli-device:input": { "interface": interface, "extra": "x" } }),
    ] {
        let result = guard(backend.action(&lab.device, path, &bad.to_string())).await?;
        assert!(result.is_err(), "{bad} must be refused");
    }
    let unknown = json!({ "example-cli-device:input": {} }).to_string();
    let result = guard(backend.action(&lab.device, "/example-cli-device:nosuch", &unknown)).await?;
    assert!(result.is_err());
    let after = journal(&lab).await;
    assert_eq!(before, after, "a refused action sends nothing");
    Ok(())
}

// ------------------------------------------------------------------ secrets and transports

// exigence: NSO-DEVICE-AUTHGROUP-07
#[tokio::test]
async fn cli_secondary_password_is_used_without_being_logged() -> R {
    init_logs();
    let enable = format!("en-{}", random_hex(8)?);
    let lab = Lab::start(Spec {
        enable_password: Some(enable.clone()),
        ..Spec::new(Rollback::Inverse)
    })
    .await?;
    let backend = lab.open().await?;
    // The configuration can only be read in privileged mode: the secondary password was answered.
    lab.config(&backend).await?;
    let host = format!("h{}", random_hex(3)?);
    guard(apply(&backend, &lab.device, &[leaf("hostname", &host, 0)])).await???;
    assert!(journal(&lab).await.contains(&"enable".to_owned()));
    assert_eq!(lab.sim.config().await, vec![format!("hostname {host}")]);

    // A wrong secondary password never gives access, and never leaks.
    let wrong = format!("wr-{}", random_hex(8)?);
    let other = builtin::create(BuiltinKind::Cli)?;
    let connected = guard(other.connect(
        &lab.target(&lab.settings()),
        &lab.credentials_with(Some(&wrong)),
    ))
    .await?;
    let mut texts = Vec::new();
    match connected {
        Err(e) => texts.push(format!("{e} {e:?}")),
        Ok(()) => {
            let read = guard(other.get_config(&lab.device, &[])).await?;
            let e = err_of(read)?;
            texts.push(format!("{e} {e:?}"));
        }
    }
    for text in &texts {
        for secret in [&enable, &wrong, &lab.password] {
            assert!(
                !text.contains(secret.as_str()),
                "a secret leaked in an error: {text}"
            );
        }
    }
    let recorded = logs();
    for secret in [&enable, &wrong, &lab.password] {
        assert!(
            !recorded.contains(secret.as_str()),
            "a secret leaked in the logs"
        );
    }
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn cli_telnet_profile_works_through_the_same_backend() -> R {
    let lab = Lab::start(Spec {
        wire: Wire::Telnet,
        allow_telnet: true,
        ..Spec::new(Rollback::Inverse)
    })
    .await?;
    let backend = lab.open().await?;
    let (prefix, via, host) = (
        format!("p{}", random_hex(3)?),
        format!("v{}", random_hex(3)?),
        format!("h{}", random_hex(3)?),
    );
    let (tx, plan) = prepare(
        &backend,
        &lab.device,
        &[route(&prefix, &via, 0), leaf("hostname", &host, 1)],
        false,
    )
    .await?;
    guard(backend.commit(&lab.device, &tx, &plan.token)).await??;
    let shown = plan_texts(&plan);
    assert!(find_block(&journal(&lab).await, &shown).is_some());
    let config = lab.config(&backend).await?;
    assert_eq!(find_key(&config, "hostname").map(scalar), Some(host));
    assert_eq!(find_key(&config, "prefix").map(scalar), Some(prefix));

    // Cleartext Telnet is refused unless the profile says so, and nothing is opened.
    let refused = Lab::start(Spec {
        wire: Wire::Telnet,
        allow_telnet: false,
        ..Spec::new(Rollback::Inverse)
    })
    .await?;
    let other = builtin::create(BuiltinKind::Cli)?;
    let result =
        guard(other.connect(&refused.target(&refused.settings()), &refused.credentials())).await?;
    assert!(result.is_err());
    assert!(journal(&refused).await.is_empty());
    Ok(())
}

// ------------------------------------------------------------------ package

// exigence: NSO-DEVICE-NEDID-04
#[tokio::test]
async fn cli_builtin_package_with_kind_cli_loads_its_declaration_from_the_package() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let temp = TempDir::new()?;
    let name = format!("cl{}", random_hex(3)?);
    let package = temp.0.join("packages").join(&name);
    let yang = write_model(&package)?;
    std::fs::create_dir_all(temp.0.join("state"))?;
    std::fs::write(package.join("cli.yaml"), &lab.decl)?;
    std::fs::write(package.join("README.md"), format!("# {name}\n"))?;
    std::fs::write(
        package.join("adapter.yaml"),
        format!(
            "name: {name}\nversion: 0.1.0\nprotocol: nos.adapter.v1\nruntime:\n  type: builtin\n  kind: cli\nyang_dir: yang\n"
        ),
    )?;

    let catalog = AdapterCatalog::scan(&temp.0.join("packages"))?;
    let loaded = catalog.get(&name).ok_or("the package is in the catalog")?;
    assert_eq!(
        loaded.manifest.runtime,
        RuntimeSpec::Builtin {
            kind: BuiltinKind::Cli
        }
    );
    let declaration = loaded.root.join("cli.yaml");
    assert!(declaration.is_file());

    let config = SupervisorConfig {
        state_directory: temp.0.join("state"),
        health_interval: Duration::from_secs(3600),
        stop_timeout: Duration::from_millis(500),
        ..SupervisorConfig::default()
    };
    let supervisor = guard(AdapterSupervisor::start(catalog, config)).await??;
    let served = guard(supervisor.ensure_running(&name)).await??;
    let caps = guard(served.describe()).await??;
    assert_eq!(caps.protocol_version, 1);
    let report = supervisor
        .status()
        .into_iter()
        .find(|r| r.name == name)
        .ok_or("no status report")?;
    assert_eq!(report.status, AdapterStatus::Running);
    assert!(report.pid.is_none(), "a built-in adapter has no process");

    // The served backend is the real CLI adapter: its declaration comes from the package folder.
    let settings = lab.settings_at(&declaration, &yang);
    guard(served.connect(&lab.target(&settings), &lab.credentials())).await??;
    let host = format!("h{}", random_hex(3)?);
    guard(apply(&served, &lab.device, &[leaf("hostname", &host, 0)])).await???;
    let text = guard(served.get_config(&lab.device, &[])).await??;
    assert!(text.contains(&host), "{text}");
    supervisor.stop_all().await;
    Ok(())
}

// ------------------------------------------------------------------ sessions, masking, timeouts

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn cli_session_is_discarded_after_an_error_and_a_new_one_is_used_next_time() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    lab.config(&backend).await?;
    let opened = count_of(&journal(&lab).await, "enable");
    assert!(opened >= 1, "the session leaves the user mode with enable");

    let probe = format!("q{}", random_hex(3)?);
    let error = err_of(apply(&backend, &lab.device, &[leaf("probe", &probe, 0)]).await?)?;
    assert_eq!(error.effect(), AdapterEffect::Unchanged, "{error}");

    // The next call works, on a new session: the device saw a new login sequence.
    lab.config(&backend).await?;
    let reopened = count_of(&journal(&lab).await, "enable");
    assert!(
        reopened > opened,
        "no new session after the error: {opened} then {reopened}"
    );
    let host = format!("h{}", random_hex(3)?);
    guard(apply(&backend, &lab.device, &[leaf("hostname", &host, 0)])).await???;
    assert_eq!(lab.sim.config().await, vec![format!("hostname {host}")]);
    Ok(())
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn cli_sensitive_values_are_masked_in_plan_and_journal_but_sent_to_the_device() -> R {
    init_logs();
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    let secret = format!("S3cr3t-{}", random_hex(8)?);
    let visible = format!("vis-{}", random_hex(4)?);
    let changes = [
        leaf("hostname", &visible, 0),
        leaf("enable-secret", &secret, 1),
    ];
    let (tx, plan) = prepare(&backend, &lab.device, &changes, false).await?;
    assert!(
        plan.plan.iter().any(|s| s.sensitive),
        "the secret step is flagged: {plan:?}"
    );
    assert!(plan.plan.iter().any(|s| !s.sensitive), "{plan:?}");
    for step in &plan.plan {
        if step.sensitive {
            assert_eq!(step.display_text(), "***");
        }
        assert!(!step.display_text().contains(&secret));
    }
    assert!(!format!("{plan:?}").contains(&secret), "Debug of the plan");
    assert!(plan.warnings.iter().all(|w| !w.contains(&secret)));
    assert!(plan_texts(&plan).contains(&format!("hostname {visible}")));

    // The device receives the real value; the journal of NOS never holds it.
    guard(backend.commit(&lab.device, &tx, &plan.token)).await??;
    let sent = journal(&lab).await;
    assert!(
        sent.contains(&format!("enable secret {secret}")),
        "{sent:?}"
    );
    assert!(
        lab.sim
            .config()
            .await
            .contains(&format!("enable secret {secret}"))
    );
    assert!(!logs().contains(&secret), "the secret reached the logs");
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn cli_command_timeout_gives_an_uncertain_effect() -> R {
    let spec = Spec {
        timeout_ms: 500,
        ..Spec::new(Rollback::Nothing)
    };
    let (prefix, via) = (
        format!("p{}", random_hex(3)?),
        format!("v{}", random_hex(3)?),
    );
    let changes = [route(&prefix, &via, 0)];

    // Calibration on a first device: how many commands precede `configure terminal` in a commit.
    let calibration = Lab::start(spec.clone()).await?;
    let backend = calibration.open().await?;
    let (tx, plan) = prepare(&backend, &calibration.device, &changes, false).await?;
    let start = journal(&calibration).await.len();
    guard(backend.commit(&calibration.device, &tx, &plan.token)).await??;
    let sent = journal(&calibration).await;
    let enter = sent
        .iter()
        .skip(start)
        .position(|l| l == "configure terminal")
        .ok_or("configure terminal was not sent")?;

    // The same sequence on a second device, silent on the first command after the preamble.
    let lab = Lab::start(spec).await?;
    let backend = lab.open().await?;
    let (tx, plan) = prepare(&backend, &lab.device, &changes, false).await?;
    for _ in 0..=enter {
        lab.sim.inject(SimulatedFailure::AnsiNoise).await;
    }
    lab.sim
        .inject(SimulatedFailure::Silence {
            duration: Duration::from_secs(3),
        })
        .await;
    let error = err_of(commit(&backend, &lab.device, &tx, &plan).await?)?;
    assert_eq!(error.effect(), AdapterEffect::Uncertain, "{error}");
    let line = format!("ip route {prefix} {via}");
    assert_eq!(
        count_of(&journal(&lab).await, &line),
        1,
        "the line that timed out must not be sent again blindly"
    );
    Ok(())
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn cli_commit_reports_the_lines_sent_count_for_the_rollback_token() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    let (prefix, via, host) = (
        format!("p{}", random_hex(3)?),
        format!("v{}", random_hex(3)?),
        format!("h{}", random_hex(3)?),
    );
    let (tx, plan) = prepare(
        &backend,
        &lab.device,
        &[route(&prefix, &via, 0), leaf("hostname", &host, 1)],
        false,
    )
    .await?;
    let outcome = guard(backend.commit(&lab.device, &tx, &plan.token)).await??;
    let sent = u32::try_from(plan.plan.len())?;
    assert_eq!(outcome.steps_applied, sent, "every line of the plan left");
    assert!(!outcome.revert_token.is_empty());
    assert!(
        !outcome.revert_token.contains(&via),
        "the token holds no device value"
    );

    // The token undoes exactly what was sent: inverses, in the reverse order.
    let before = journal(&lab).await.len();
    guard(backend.revert(&lab.device, &tx, &outcome.revert_token)).await??;
    let undone: Vec<String> = journal(&lab).await.into_iter().skip(before).collect();
    let first = undone
        .iter()
        .position(|l| *l == format!("no hostname {host}"));
    let second = undone
        .iter()
        .position(|l| *l == format!("no ip route {prefix}"));
    match (first, second) {
        (Some(a), Some(b)) => assert!(a < b, "reverse order: {undone:?}"),
        other => return Err(format!("inverse lines missing ({other:?}): {undone:?}").into()),
    }
    assert!(lab.sim.config().await.is_empty());

    // Idempotent: a second revert is a success that writes nothing.
    let count = journal(&lab).await.len();
    guard(backend.revert(&lab.device, &tx, &outcome.revert_token)).await??;
    let again = journal(&lab).await;
    assert_eq!(
        count_of(&again, &format!("no hostname {host}")),
        1,
        "{again:?}"
    );
    assert!(again.len() >= count);
    Ok(())
}

// ------------------------------------------------------------------ notifications

// exigence: NSO-DEVICE-NEDID-04
#[tokio::test]
async fn cli_notifications_are_declared_unsupported() -> R {
    let lab = Lab::start(Spec::new(Rollback::Inverse)).await?;
    let backend = lab.open().await?;
    let caps = guard(backend.describe()).await??;
    assert!(!caps.notifications);
    let devices = vec![lab.device.clone()];
    let result = guard(backend.notifications(&devices)).await?;
    match result {
        Err(AdapterError::NotSupported { .. }) => {}
        Err(other) => return Err(format!("expected NotSupported, got {other:?}").into()),
        Ok(_) => return Err("expected NotSupported, got a stream".into()),
    }
    Ok(())
}
