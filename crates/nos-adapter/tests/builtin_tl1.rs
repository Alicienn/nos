//! Locked acceptance tests (WP1128T): the built-in TL1 adapter (`runtime: builtin`, `kind: tl1`)
//! of `nos-adapter`. It drives a TL1 device (GR-831 style) over SSH or plain TCP, with a
//! declarative mapping between YANG resources and TL1 commands, and undoes a failed transaction
//! with inverse commands (TL1 has no native transaction).
//!
//! The adapter is reached through `nos_adapter::builtin::create(BuiltinKind::Tl1)` (and, for the
//! package test, through the supervisor). The SSH device is the TL1 simulator of the testkit
//! (`nos_testkit::sim_tl1`) on the loopback interface: its journal (the commands it received, the
//! login password masked) is the independent oracle for what the adapter really sent. The plain TCP
//! device is a tiny server written in this file, which also counts the commands in flight. The
//! model, the verbs and the texts are invented: no vendor syntax. Every credential, name and value
//! is drawn at random at run time.
//!
//! Conventions chosen by these tests where the contract leaves room (also listed in the report):
//! - `settings` of the profile: `mapping_file` (path of the YAML mapping), `yang_dir` (path of the
//!   directory holding the `.yang` model), `transport` (`ssh`, the default, or `tcp`), `tid` (target
//!   identifier written in every command, empty by default), `command_timeout_ms`, `keepalive_ms`
//!   (idle traffic period, off by default) and `actions`. Any other key is refused. Credentials: the
//!   user name of `Credentials` and the secret `password` (the names `user_param` and
//!   `password_param` of the mapping);
//! - the mapping is the YAML of the package text; a mapping that holds an unknown key, an unknown
//!   placeholder or an unknown `kind` is refused by `connect`, before any command is sent. The
//!   `retrieve.aid` of these tests is empty (all entities of the module), `data` names the leaves of
//!   a data line: `AID,leaf=value,leaf=value`, the keys being the YANG leaf names; the parameters
//!   of `create` and `modify` use the same names (`name={name}`, `{param}={value}`); a `create`
//!   parameter whose leaf has no value is left out; `modify` is one command per changed leaf;
//! - the text of a plan step is the TL1 command with an empty CTAG block
//!   (`VERB:TID:AID::::PARAMS`), the CTAG being drawn at send time; a step that holds a value of a
//!   `sensitive` leaf is flagged `sensitive` (its display text is `***`); `commit` sends the commands
//!   of the plan and nothing else, in the order of `Change.order`, `steps_applied` being their count;
//! - inverse commands: `DLT` for an `ENT`, `ED` with the old value for an `ED`, `ENT` with the old
//!   leaves for a `DLT`; they are sent in reverse order for the commands the device accepted only
//!   (a denied command is not undone); the revert token holds the same inverses (a second revert
//!   sends nothing);
//! - `DENY` becomes `RejectedByDevice` whose message holds the four-letter code; the effect is
//!   `Unchanged` when nothing was applied or everything was undone, `Uncertain` after a delay;
//! - an action is declared in `settings.actions`: `{"/module:name": {verb, aid, params, inputs:
//!   {name: regex}, output: regex}}`, the output being parsed from the first data line with the
//!   named groups of `output`; its input is `{"module:input": {...}}`, its output
//!   `{"module:output": {...}}`; an unknown action is `NotSupported`;
//! - the keepalive is any command sent while the session is idle; the fingerprint is the SHA-256
//!   (hexadecimal) of the configuration read, the lines matching `ignore` removed.
//!
//! Waits are on events with a wide guard delay, never on a measured duration.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Debug;
use std::future::Future;
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::Duration;

use nos_adapter::backend::{
    AdapterBackend, Change, ChangeOp, CommitOutcome, ConnectionTarget, FingerprintKind,
    NotificationKind, NotificationSeverity, PreparedPlan, RollbackStrategy,
};
use nos_adapter::builtin;
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::{AdapterEffect, AdapterError};
use nos_adapter::package::{AdapterCatalog, BuiltinKind, RuntimeSpec};
use nos_adapter::supervisor::{AdapterStatus, AdapterSupervisor, SupervisorConfig};
use nos_testkit::sim_tl1::{SimTl1, SimTl1Config, SimTl1Handle, SimulatedFailure};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_stream::StreamExt;
use tracing_subscriber::layer::SubscriberExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);

const MODEL: &str = r#"
module example-tl1 {
  yang-version 1.1;
  namespace "urn:example:tl1";
  prefix et;
  container ports {
    list port {
      key aid;
      leaf aid { type string; }
      leaf name { type string; }
      leaf admin-state { type string; }
      leaf speed { type uint32; }
      leaf password { type string; }
    }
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

/// A random number below 60 000 (a valid `uint32` value).
fn random_number() -> R<u32> {
    Ok(u32::from(u16::from_str_radix(&random_hex(2)?, 16)?) % 60_000)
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

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Every scalar found under `key`, at any depth.
fn collect_key(value: &Value, key: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (name, child) in map {
                if name == key {
                    out.push(scalar(child));
                }
                collect_key(child, key, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_key(child, key, out);
            }
        }
        _ => {}
    }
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

/// The `aid` of every port of a configuration document.
fn aids(config: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_key(config, "aid", &mut out);
    out.sort();
    out
}

/// The entry of the port `aid` in a configuration document.
fn port_entry<'a>(config: &'a Value, aid: &str) -> Option<&'a Value> {
    let ports = find_key(config, "port")?;
    ports
        .as_array()?
        .iter()
        .find(|entry| entry.get("aid").map(scalar).as_deref() == Some(aid))
}

fn leaf_of(config: &Value, aid: &str, leaf: &str) -> Option<String> {
    port_entry(config, aid)?.get(leaf).map(scalar)
}

fn port_path(aid: &str) -> String {
    format!("/example-tl1:ports/port[aid='{aid}']")
}

fn change(path: String, op: ChangeOp, value: String, order: u32) -> Change {
    Change {
        path,
        op,
        value_json: value,
        order,
    }
}

/// Creation of a port with the given leaves (an RFC 7951 object).
fn create_with(aid: &str, mut fields: Value, order: u32) -> Change {
    fields["aid"] = json!(aid);
    change(port_path(aid), ChangeOp::Create, fields.to_string(), order)
}

fn create_port(aid: &str, name: &str, state: &str, order: u32) -> Change {
    create_with(aid, json!({ "name": name, "admin-state": state }), order)
}

/// New value of the `admin-state` leaf of an existing port.
fn set_state(aid: &str, state: &str, order: u32) -> Change {
    change(
        format!("{}/admin-state", port_path(aid)),
        ChangeOp::Replace,
        json!(state).to_string(),
        order,
    )
}

fn delete_port(aid: &str, order: u32) -> Change {
    change(port_path(aid), ChangeOp::Delete, "null".to_owned(), order)
}

/// Inventory entry of the simulator holding one port (`RTRV-PORT:<aid>`).
fn seed(aid: &str, name: &str, state: &str, speed: u32) -> (String, Vec<String>) {
    (
        format!("RTRV-PORT:{aid}"),
        vec![format!(
            "{aid},name={name},admin-state={state},speed={speed}"
        )],
    )
}

/// One TL1 command as the device saw it (or as a plan step shows it).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cmd {
    verb: String,
    aid: String,
    ctag: String,
    params: Vec<String>,
}

impl Cmd {
    /// Parses `VERB:TID:AID:CTAG:::PARAMS[;]`.
    fn parse(text: &str) -> Option<Self> {
        let body = text.trim().trim_end_matches(';');
        let blocks: Vec<&str> = body.split(':').collect();
        if blocks.len() < 4 {
            return None;
        }
        let params = blocks.get(6..).map(|b| b.join(":")).unwrap_or_default();
        Some(Self {
            verb: blocks.first()?.trim().to_ascii_uppercase(),
            aid: blocks.get(2)?.trim().to_owned(),
            ctag: blocks.get(3)?.trim().to_owned(),
            params: params
                .split(',')
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect(),
        })
    }

    fn is_edit(&self) -> bool {
        ["ENT-", "ED-", "DLT-"]
            .iter()
            .any(|prefix| self.verb.starts_with(prefix))
    }

    /// The command without its CTAG.
    fn shape(&self) -> (String, String, Vec<String>) {
        (self.verb.clone(), self.aid.clone(), self.params.clone())
    }
}

/// The edit commands (`ENT`, `ED`, `DLT`) of a journal, in order.
fn edits(journal: &[String]) -> Vec<Cmd> {
    journal
        .iter()
        .filter_map(|line| Cmd::parse(line))
        .filter(Cmd::is_edit)
        .collect()
}

fn shapes(commands: &[Cmd]) -> Vec<(String, String, Vec<String>)> {
    commands.iter().map(Cmd::shape).collect()
}

fn expect(verb: &str, aid: &str, params: &[&str]) -> (String, String, Vec<String>) {
    (
        verb.to_owned(),
        aid.to_owned(),
        params.iter().map(|p| (*p).to_owned()).collect(),
    )
}

/// The commands of a plan, parsed (the real text, not the masked display).
fn plan_cmds(plan: &PreparedPlan) -> R<Vec<Cmd>> {
    plan.plan
        .iter()
        .map(|step| Cmd::parse(&step.text).ok_or_else(|| format!("not a TL1 command: {step:?}")))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn count_logins(journal: &[String]) -> usize {
    journal
        .iter()
        .filter(|l| l.starts_with("ACT-USER:"))
        .count()
}

/// True when `text` holds a run of 64 hexadecimal digits (a SHA-256 value).
fn has_sha256(text: &str) -> bool {
    let mut run = 0;
    for c in text.chars() {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run >= 64 {
            return true;
        }
    }
    false
}

// ------------------------------------------------------------------ log capture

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
    String::from_utf8_lossy(&lock(&log_buffer().0)).into_owned()
}

// ------------------------------------------------------------------ the mapping

/// The YAML mapping of the invented TL1 device.
fn mapping_text(name: &str) -> String {
    format!(
        r#"name: {name}
login: {{ verb: ACT-USER, user_param: username, password_param: password, logout: CANC-USER }}
errors: {{ denied: DENY }}
resources:
  - path: /example-tl1:ports/port
    key: aid
    retrieve: {{ verb: RTRV-PORT, aid: "", data: 'AID:name=,admin-state=,speed=' }}
    create: {{ verb: ENT-PORT, aid: "{{aid}}", params: ["name={{name}}", "admin-state={{admin-state}}", "speed={{speed}}", "password={{password}}"] }}
    modify: {{ verb: ED-PORT, aid: "{{aid}}", params: ["{{param}}={{value}}"] }}
    delete: {{ verb: DLT-PORT, aid: "{{aid}}" }}
leaves: {{ /example-tl1:ports/port/password: {{ sensitive: true }} }}
autonomous:
  - match: {{ code: '^REPT ALM' }}
    kind: ALARM
    severity_from: atag_class
  - match: {{ code: '^REPT EVT CFG' }}
    kind: CONFIG_CHANGE
ignore: ['^\s*TIME=']
"#
    )
}

// ------------------------------------------------------------------ the devices

/// A temporary directory (mode `0700`) removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> R<Arc<Self>> {
        let root = std::env::temp_dir().join(format!("nstl1{}", random_hex(4)?));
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
    std::fs::write(yang.join("example-tl1.yang"), MODEL)?;
    Ok(yang)
}

/// The mapping and the model of a device, in a temporary directory.
struct Files {
    dir: Arc<TempDir>,
    name: String,
}

impl Files {
    fn new(mapping: Option<String>) -> R<Self> {
        let dir = TempDir::new()?;
        let name = format!("tl1-{}", random_hex(4)?);
        write_model(&dir.0)?;
        std::fs::write(
            dir.0.join("tl1.yaml"),
            mapping.unwrap_or_else(|| mapping_text(&name)),
        )?;
        Ok(Self { dir, name })
    }

    fn settings(&self, transport: &str, tid: &str) -> Value {
        json!({
            "mapping_file": self.dir.0.join("tl1.yaml").to_string_lossy(),
            "yang_dir": self.dir.0.join("yang").to_string_lossy(),
            "transport": transport,
            "tid": tid,
        })
    }
}

fn credentials(user: &str, password: &str) -> Credentials {
    let mut credentials = Credentials::with_username(user.to_owned());
    credentials.insert_secret("password", password.as_bytes().to_vec());
    credentials
}

/// What a test asks of the simulated device and of the profile.
#[derive(Default, Clone)]
struct Spec {
    inventory: Vec<(String, Vec<String>)>,
    timeout_ms: Option<u64>,
    keepalive_ms: Option<u64>,
    actions: Option<Value>,
    mapping: Option<String>,
}

/// A running SSH simulator plus the files and credentials the profile needs.
struct Lab {
    sim: SimTl1Handle,
    files: Files,
    device: String,
    tid: String,
    user: String,
    password: String,
    spec: Spec,
}

impl Lab {
    async fn start(spec: Spec) -> R<Self> {
        let files = Files::new(spec.mapping.clone())?;
        let tid = format!("TID-{}", random_hex(3)?);
        let user = format!("user-{}", random_hex(3)?);
        let password = format!("pw-{}", random_hex(8)?);
        let sim = dbg(SimTl1::start(SimTl1Config {
            tid: tid.clone(),
            username: user.clone(),
            password: password.clone(),
            initial_inventory: spec.inventory.iter().cloned().collect(),
        })
        .await)?;
        Ok(Self {
            sim,
            files,
            device: format!("dev-{}", random_hex(3)?),
            tid,
            user,
            password,
            spec,
        })
    }

    fn settings(&self) -> Value {
        let mut settings = self.files.settings("ssh", &self.tid);
        if let Some(ms) = self.spec.timeout_ms {
            settings["command_timeout_ms"] = json!(ms);
        }
        if let Some(ms) = self.spec.keepalive_ms {
            settings["keepalive_ms"] = json!(ms);
        }
        if let Some(actions) = &self.spec.actions {
            settings["actions"] = actions.clone();
        }
        settings
    }

    fn target(&self, settings: &Value, fingerprint: Option<String>) -> ConnectionTarget {
        ConnectionTarget {
            device: self.device.clone(),
            address: "127.0.0.1".to_owned(),
            port: self.sim.address().port(),
            settings_json: settings.to_string(),
            host_fingerprint: fingerprint,
        }
    }

    fn credentials(&self) -> Credentials {
        credentials(&self.user, &self.password)
    }

    /// A fresh backend and the result of its `connect` with the given settings.
    async fn connect_with(
        &self,
        settings: &Value,
        fingerprint: Option<String>,
    ) -> R<(Arc<dyn AdapterBackend>, Result<(), AdapterError>)> {
        let backend = builtin::create(BuiltinKind::Tl1)?;
        let target = self.target(settings, fingerprint);
        let result = guard(backend.connect(&target, &self.credentials())).await?;
        Ok((backend, result))
    }

    /// A fresh backend connected to this device.
    async fn open(&self) -> R<Arc<dyn AdapterBackend>> {
        let fingerprint = Some(self.sim.host_key_fingerprint().to_owned());
        let (backend, result) = self.connect_with(&self.settings(), fingerprint).await?;
        result?;
        Ok(backend)
    }

    /// The configuration of the device as the adapter returns it.
    async fn config(&self, backend: &Arc<dyn AdapterBackend>) -> R<Value> {
        let text = guard(backend.get_config(&self.device, &[])).await??;
        Ok(serde_json::from_str(&text)?)
    }
}

async fn journal(lab: &Lab) -> Vec<String> {
    lab.sim.log().await
}

/// Polls the journal of the simulator until `done` holds (the guard delay ends the wait).
async fn wait_until(lab: &Lab, done: impl Fn(&[String]) -> bool) -> R<Vec<String>> {
    guard(async {
        loop {
            let sent = lab.sim.log().await;
            if done(&sent) {
                break sent;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
}

/// A plain TCP TL1 device: login, `RTRV`, `ENT`, `ED` and `DLT` on one table, a journal, and the
/// highest number of commands received and not yet answered (each answer is slightly delayed).
struct MiniState {
    tid: String,
    user: String,
    password: String,
    journal: Mutex<Vec<String>>,
    store: Mutex<BTreeMap<String, String>>,
    pending: AtomicUsize,
    max_pending: AtomicUsize,
}

struct MiniServer {
    address: SocketAddr,
    state: Arc<MiniState>,
    task: JoinHandle<()>,
}

impl Drop for MiniServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MiniServer {
    async fn start(user: &str, password: &str, tid: &str, seeded: &[(String, String)]) -> R<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let state = Arc::new(MiniState {
            tid: tid.to_owned(),
            user: user.to_owned(),
            password: password.to_owned(),
            journal: Mutex::new(Vec::new()),
            store: Mutex::new(seeded.iter().cloned().collect()),
            pending: AtomicUsize::new(0),
            max_pending: AtomicUsize::new(0),
        });
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(mini_connection(Arc::clone(&shared), socket));
            }
        });
        Ok(Self {
            address,
            state,
            task,
        })
    }

    fn journal(&self) -> Vec<String> {
        lock(&self.state.journal).clone()
    }

    fn target(&self, device: &str, settings: &Value) -> ConnectionTarget {
        ConnectionTarget {
            device: device.to_owned(),
            address: "127.0.0.1".to_owned(),
            port: self.address.port(),
            settings_json: settings.to_string(),
            host_fingerprint: None,
        }
    }
}

/// Reads commands as they arrive (so that pipelining is seen) and answers them one by one.
async fn mini_connection(state: Arc<MiniState>, socket: TcpStream) {
    let (mut reader, mut writer) = socket.into_split();
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<String>();
    let answering = Arc::clone(&state);
    let responder = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
            answering.pending.fetch_sub(1, Ordering::SeqCst);
            let reply = mini_answer(&answering, &command);
            if writer.write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
    });
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buffer.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
        while let Some(end) = buffer.iter().position(|b| *b == b';') {
            let raw: Vec<u8> = buffer.drain(..=end).collect();
            let text = String::from_utf8_lossy(raw.get(..end).unwrap_or_default()).into_owned();
            let now = state.pending.fetch_add(1, Ordering::SeqCst) + 1;
            state.max_pending.fetch_max(now, Ordering::SeqCst);
            if sender.send(text).is_err() {
                break;
            }
        }
    }
    drop(sender);
    let _ = responder.await;
}

fn mini_answer(state: &MiniState, text: &str) -> String {
    let blocks: Vec<&str> = text.trim().split(':').collect();
    let block = |index: usize| blocks.get(index).map_or("", |b| b.trim());
    let verb = block(0).to_ascii_uppercase();
    let (aid, ctag) = (block(2), block(3));
    let entry = if verb == "ACT-USER" {
        format!(
            "{}:********",
            blocks.iter().take(6).copied().collect::<Vec<_>>().join(":")
        )
    } else {
        text.trim().to_owned()
    };
    lock(&state.journal).push(entry);
    let head = format!("\r\n\r\n   {} 26-01-01 00:00:00\r\n", state.tid);
    let complete = |lines: &[String]| {
        let body: String = lines.iter().map(|l| format!("   \"{l}\"\r\n")).collect();
        format!("{head}M  {ctag} COMPLD\r\n{body};\r\n")
    };
    let deny = |code: &str| format!("{head}M  {ctag} DENY\r\n   {code}\r\n;\r\n");
    let params = blocks.get(6..).map(|b| b.join(":")).unwrap_or_default();
    let mut store = lock(&state.store);
    match verb.split_once('-') {
        Some(("ACT", _)) => {
            if aid == state.user && params == state.password {
                complete(&[])
            } else {
                deny("IDNV")
            }
        }
        Some(("CANC", _)) => complete(&[]),
        Some(("RTRV", _)) => {
            if aid.is_empty() {
                complete(&store.values().cloned().collect::<Vec<_>>())
            } else {
                match store.get(aid) {
                    Some(line) => complete(std::slice::from_ref(line)),
                    None => deny("IIAC"),
                }
            }
        }
        Some((action @ ("ENT" | "ED" | "DLT"), _)) => {
            let line = if params.is_empty() {
                aid.to_owned()
            } else {
                format!("{aid},{params}")
            };
            let known = store.contains_key(aid);
            match (action, known) {
                ("ENT", false) | ("ED", true) => {
                    store.insert(aid.to_owned(), line);
                    complete(&[])
                }
                ("DLT", true) => {
                    store.remove(aid);
                    complete(&[])
                }
                ("ENT", true) => deny("IEAE"),
                _ => deny("IIAC"),
            }
        }
        _ => deny("ICNV"),
    }
}

// ------------------------------------------------------------------ transactions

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

/// Reads the seeded port, creates `fresh` and reads it back (the same on every transport).
async fn read_write_scenario(
    backend: &Arc<dyn AdapterBackend>,
    device: &str,
    seeded: &str,
    fresh: &str,
) -> R {
    let text = guard(backend.get_config(device, &[])).await??;
    let config: Value = serde_json::from_str(&text)?;
    assert!(aids(&config).contains(&seeded.to_owned()), "{text}");
    let name = format!("n{}", random_hex(3)?);
    guard(apply(
        backend,
        device,
        &[create_port(fresh, &name, "up", 0)],
    ))
    .await???;
    let text = guard(backend.get_config(device, &[])).await??;
    let config: Value = serde_json::from_str(&text)?;
    assert!(aids(&config).contains(&fresh.to_owned()), "{text}");
    assert_eq!(leaf_of(&config, fresh, "name"), Some(name), "{text}");
    Ok(())
}

// ------------------------------------------------------------------ description, session, reading

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn tl1b_describe_declares_inverse_commands_and_notifications() -> R {
    let backend = builtin::create(BuiltinKind::Tl1)?;
    let check = |caps: &nos_adapter::backend::Capabilities| {
        assert_eq!(caps.protocol_version, 1);
        assert!(!caps.atomic_commit, "TL1 has no atomic commit");
        assert_eq!(caps.rollback, RollbackStrategy::InverseCommands);
        assert!(caps.notifications);
        assert_eq!(caps.fingerprint, FingerprintKind::HashOfConfig);
        assert_eq!(caps.native_plan_language, "tl1");
        assert!(caps.max_changes_per_prepare > 0);
        assert!(!caps.adapter_name.is_empty());
    };
    check(&guard(backend.describe()).await??);

    // The same once a device is connected.
    let lab = Lab::start(Spec::default()).await?;
    let connected = lab.open().await?;
    check(&guard(connected.describe()).await??);
    Ok(())
}

// exigence: NSO-DEVICE-AUTHGROUP-01
#[tokio::test]
async fn tl1b_connect_logs_in_and_disconnect_logs_out() -> R {
    let lab = Lab::start(Spec::default()).await?;
    let backend = lab.open().await?;

    // The first command is the login with the user of the resolved credentials.
    let sent = journal(&lab).await;
    let first = sent.first().ok_or("nothing was sent")?;
    let login = Cmd::parse(first).ok_or("the first line is not a command")?;
    assert_eq!(login.verb, "ACT-USER", "{sent:?}");
    assert_eq!(login.aid, lab.user, "{sent:?}");
    assert!(
        sent.iter().all(|l| !l.contains(&lab.password)),
        "the password is never shown by the journal: {sent:?}"
    );
    assert_eq!(count_logins(&sent), 1);

    // A wrong password is an authentication failure that names no secret.
    let wrong = format!("wrong-{}", random_hex(6)?);
    let other = builtin::create(BuiltinKind::Tl1)?;
    let target = lab.target(
        &lab.settings(),
        Some(lab.sim.host_key_fingerprint().to_owned()),
    );
    let result = guard(other.connect(&target, &credentials(&lab.user, &wrong))).await?;
    let error = err_of(result)?;
    assert!(
        matches!(error, AdapterError::AuthFailed { .. }),
        "{error:?}"
    );
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains(&wrong) && !shown.contains(&lab.password));

    // The logout is `CANC-USER`; afterwards the device is no longer connected.
    guard(backend.disconnect(&lab.device)).await??;
    let sent = wait_until(&lab, |j| j.iter().any(|l| l.starts_with("CANC-USER:"))).await?;
    let logout = sent
        .iter()
        .filter_map(|l| Cmd::parse(l))
        .find(|c| c.verb == "CANC-USER")
        .ok_or("no logout")?;
    assert_eq!(logout.aid, lab.user);
    let error = err_of(guard(backend.get_config(&lab.device, &[])).await?)?;
    assert!(
        matches!(error, AdapterError::NotConnected { .. }),
        "{error:?}"
    );
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-09
#[tokio::test]
async fn tl1b_get_config_runs_the_declared_retrieve_commands_into_a_tree() -> R {
    let (a, b) = (
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
    );
    let (name_a, name_b) = (
        format!("n{}", random_hex(3)?),
        format!("n{}", random_hex(3)?),
    );
    let (speed_a, speed_b) = (random_number()?, random_number()?);
    let lab = Lab::start(Spec {
        inventory: vec![
            seed(&a, &name_a, "up", speed_a),
            seed(&b, &name_b, "down", speed_b),
            // A volatile line of the device, declared in `ignore`: never a port.
            (
                "RTRV-PORT:ZZ-TIME".to_owned(),
                vec!["TIME=2026-01-01".to_owned()],
            ),
        ],
        ..Spec::default()
    })
    .await?;
    let backend = lab.open().await?;
    let config = lab.config(&backend).await?;

    let mut expected = vec![a.clone(), b.clone()];
    expected.sort();
    assert_eq!(aids(&config), expected, "{config}");
    assert_eq!(leaf_of(&config, &a, "name"), Some(name_a));
    assert_eq!(leaf_of(&config, &a, "admin-state"), Some("up".to_owned()));
    assert_eq!(leaf_of(&config, &a, "speed"), Some(speed_a.to_string()));
    assert_eq!(leaf_of(&config, &b, "name"), Some(name_b));
    assert_eq!(leaf_of(&config, &b, "admin-state"), Some("down".to_owned()));
    assert_eq!(leaf_of(&config, &b, "speed"), Some(speed_b.to_string()));
    let sent = journal(&lab).await;
    assert!(
        sent.iter()
            .filter_map(|l| Cmd::parse(l))
            .any(|c| c.verb == "RTRV-PORT"),
        "the declared retrieve command was sent: {sent:?}"
    );

    // A value outside the type of the leaf (uint32) never becomes a tree.
    let bad = Lab::start(Spec {
        inventory: vec![(
            format!("RTRV-PORT:{a}"),
            vec![format!("{a},name=x,admin-state=up,speed=not-a-number")],
        )],
        ..Spec::default()
    })
    .await?;
    if let Ok(backend) = bad.open().await {
        let text = guard(backend.get_config(&bad.device, &[])).await?;
        assert!(text.is_err(), "an invalid value must be refused: {text:?}");
    }
    Ok(())
}

// ------------------------------------------------------------------ plans and commits

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn tl1b_prepare_returns_the_tl1_commands_as_the_native_plan_with_the_password_masked() -> R {
    let (existing, doomed, fresh) = (
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
    );
    let lab = Lab::start(Spec {
        inventory: vec![
            seed(&existing, "ne", "up", 10),
            seed(&doomed, "nd", "up", 20),
        ],
        ..Spec::default()
    })
    .await?;
    let backend = lab.open().await?;
    let secret = format!("S3cr3t-{}", random_hex(8)?);
    let name = format!("n{}", random_hex(3)?);
    let changes = [
        create_with(
            &fresh,
            json!({ "name": name, "admin-state": "up", "speed": 77, "password": secret }),
            0,
        ),
        set_state(&existing, "down", 1),
        delete_port(&doomed, 2),
    ];
    let (_, plan) = prepare(&backend, &lab.device, &changes, false).await?;

    // The plan is the list of TL1 commands, in the order of the changes.
    let commands = plan_cmds(&plan)?;
    assert_eq!(
        shapes(&commands),
        vec![
            expect(
                "ENT-PORT",
                &fresh,
                &[
                    &format!("name={name}"),
                    "admin-state=up",
                    "speed=77",
                    &format!("password={secret}"),
                ],
            ),
            expect("ED-PORT", &existing, &["admin-state=down"]),
            expect("DLT-PORT", &doomed, &[]),
        ]
    );

    // Only the step holding the password is sensitive, and it is masked everywhere it is shown.
    let flags: Vec<bool> = plan.plan.iter().map(|s| s.sensitive).collect();
    assert_eq!(flags, vec![true, false, false], "{plan:?}");
    let shown = plan_texts(&plan);
    assert_eq!(shown.first().map(String::as_str), Some("***"));
    assert!(shown.iter().all(|t| !t.contains(&secret)), "{shown:?}");
    assert!(!format!("{plan:?}").contains(&secret), "Debug of the plan");
    assert!(plan.warnings.iter().all(|w| !w.contains(&secret)));
    assert!(!format!("{plan:?}").contains(&lab.password));

    // Preparing sends no edit command.
    assert!(edits(&journal(&lab).await).is_empty());
    Ok(())
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn tl1b_dry_run_prepare_sends_no_edit_command() -> R {
    let (existing, fresh) = (
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
    );
    let lab = Lab::start(Spec {
        inventory: vec![seed(&existing, "ne", "up", 10)],
        ..Spec::default()
    })
    .await?;
    let backend = lab.open().await?;
    let changes = [
        create_port(&fresh, "nf", "up", 0),
        set_state(&existing, "down", 1),
    ];
    let (_, dry) = prepare(&backend, &lab.device, &changes, true).await?;
    assert!(!dry.nothing_to_do);
    assert_eq!(dry.plan.len(), 2, "{dry:?}");
    let (tx, real) = prepare(&backend, &lab.device, &changes, false).await?;
    assert_eq!(
        shapes(&plan_cmds(&dry)?),
        shapes(&plan_cmds(&real)?),
        "the dry run shows the real plan"
    );
    let sent = journal(&lab).await;
    assert!(edits(&sent).is_empty(), "no ENT, ED or DLT: {sent:?}");
    let config = lab.config(&backend).await?;
    assert_eq!(aids(&config), vec![existing.clone()], "{config}");

    // The real preparation is still applicable after the dry run.
    guard(backend.commit(&lab.device, &tx, &real.token)).await??;
    assert_eq!(edits(&journal(&lab).await).len(), 2);
    Ok(())
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn tl1b_commit_sends_the_planned_commands_with_unique_ctags() -> R {
    let (existing, a, b) = (
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
    );
    let lab = Lab::start(Spec {
        inventory: vec![seed(&existing, "ne", "up", 10)],
        ..Spec::default()
    })
    .await?;
    let backend = lab.open().await?;
    lab.config(&backend).await?;
    let changes = [
        create_port(&a, "na", "up", 0),
        create_port(&b, "nb", "down", 1),
        set_state(&existing, "down", 2),
    ];
    let (tx, plan) = prepare(&backend, &lab.device, &changes, false).await?;
    let planned = plan_cmds(&plan)?;
    assert_eq!(planned.len(), 3);

    let before = journal(&lab).await.len();
    let outcome = guard(backend.commit(&lab.device, &tx, &plan.token)).await??;
    assert_eq!(outcome.steps_applied, 3);
    let all = journal(&lab).await;
    let sent: Vec<String> = all.iter().skip(before).cloned().collect();

    // Exactly the planned commands went out, in order, and nothing else.
    let commands: Vec<Cmd> = sent.iter().filter_map(|l| Cmd::parse(l)).collect();
    assert_eq!(commands.len(), sent.len(), "{sent:?}");
    assert_eq!(shapes(&commands), shapes(&planned), "{sent:?}");

    // Every command of the session carries its own CTAG.
    let mut tags: Vec<String> = all
        .iter()
        .filter_map(|l| Cmd::parse(l))
        .map(|c| c.ctag)
        .collect();
    assert!(tags.iter().all(|t| !t.is_empty()), "{all:?}");
    let total = tags.len();
    tags.sort();
    tags.dedup();
    assert_eq!(tags.len(), total, "CTAGs must be unique: {all:?}");
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn tl1b_deny_is_mapped_to_rejected_by_device_with_the_error_code() -> R {
    let aid = format!("FAC-{}", random_hex(3)?);
    let lab = Lab::start(Spec::default()).await?;
    let backend = lab.open().await?;
    let (tx, plan) = prepare(
        &backend,
        &lab.device,
        &[create_port(&aid, "nx", "up", 0)],
        false,
    )
    .await?;
    lab.sim
        .inject(SimulatedFailure::Deny {
            code: "SROF".to_owned(),
            comment: Some("service routine failed".to_owned()),
        })
        .await;
    let error = err_of(commit(&backend, &lab.device, &tx, &plan).await?)?;
    match &error {
        AdapterError::RejectedByDevice {
            message, effect, ..
        } => {
            assert!(message.contains("SROF"), "{message}");
            assert_eq!(*effect, AdapterEffect::Unchanged);
        }
        other => return Err(format!("expected RejectedByDevice, got {other:?}").into()),
    }
    let sent = edits(&journal(&lab).await);
    assert_eq!(sent.len(), 1, "no inverse for a command the device denied");
    let config = lab.config(&backend).await?;
    assert!(!aids(&config).contains(&aid), "{config}");
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn tl1b_failure_midway_undoes_applied_commands_with_their_inverses() -> R {
    let (b, c, d) = (
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
    );
    let (name_c, speed_c) = (format!("nc{}", random_hex(3)?), random_number()?);
    let lab = Lab::start(Spec {
        inventory: vec![seed(&b, "nb", "up", 5), seed(&c, &name_c, "up", speed_c)],
        ..Spec::default()
    })
    .await?;
    let first = lab.open().await?;
    let second = lab.open().await?;

    // Modify B, delete C, create D.
    let changes = [
        set_state(&b, "down", 0),
        delete_port(&c, 1),
        create_port(&d, "nd", "up", 2),
    ];
    let (tx, plan) = prepare(&first, &lab.device, &changes, false).await?;
    assert_eq!(plan.plan.len(), 3);

    // Meanwhile another session creates D: the third command will be denied (entity exists).
    guard(apply(
        &second,
        &lab.device,
        &[create_port(&d, "other", "up", 0)],
    ))
    .await???;
    let before = journal(&lab).await.len();
    let error = err_of(commit(&first, &lab.device, &tx, &plan).await?)?;
    match &error {
        AdapterError::RejectedByDevice {
            message, effect, ..
        } => {
            assert!(message.contains("IEAE"), "{message}");
            assert_eq!(*effect, AdapterEffect::Unchanged, "everything was undone");
        }
        other => return Err(format!("expected RejectedByDevice, got {other:?}").into()),
    }

    // The two commands that went through, the denied one, then the inverses in reverse order.
    let sent: Vec<Cmd> = edits(
        &journal(&lab)
            .await
            .into_iter()
            .skip(before)
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        shapes(&sent),
        vec![
            expect("ED-PORT", &b, &["admin-state=down"]),
            expect("DLT-PORT", &c, &[]),
            expect("ENT-PORT", &d, &["name=nd", "admin-state=up"]),
            expect(
                "ENT-PORT",
                &c,
                &[
                    &format!("name={name_c}"),
                    "admin-state=up",
                    &format!("speed={speed_c}"),
                ],
            ),
            expect("ED-PORT", &b, &["admin-state=up"]),
        ],
        "{sent:?}"
    );

    // The device is back as it was, and the entity of the other session was not touched.
    let config = lab.config(&second).await?;
    assert_eq!(leaf_of(&config, &b, "admin-state"), Some("up".to_owned()));
    assert_eq!(leaf_of(&config, &c, "name"), Some(name_c));
    assert_eq!(leaf_of(&config, &d, "name"), Some("other".to_owned()));
    Ok(())
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn tl1b_revert_is_idempotent() -> R {
    let (p1, p2) = (
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
    );
    let lab = Lab::start(Spec::default()).await?;
    let backend = lab.open().await?;
    let changes = [
        create_port(&p1, "n1", "up", 0),
        create_port(&p2, "n2", "up", 1),
    ];
    let (tx, plan) = prepare(&backend, &lab.device, &changes, false).await?;
    let outcome = guard(backend.commit(&lab.device, &tx, &plan.token)).await??;
    assert_eq!(aids(&lab.config(&backend).await?).len(), 2);

    guard(backend.revert(&lab.device, &tx, &outcome.revert_token)).await??;
    let after_first = edits(&journal(&lab).await);
    assert_eq!(
        shapes(&after_first.iter().skip(2).cloned().collect::<Vec<_>>()),
        vec![expect("DLT-PORT", &p2, &[]), expect("DLT-PORT", &p1, &[])],
        "the inverses are sent in reverse order"
    );
    assert!(aids(&lab.config(&backend).await?).is_empty());

    // A second revert succeeds and sends nothing.
    guard(backend.revert(&lab.device, &tx, &outcome.revert_token)).await??;
    assert_eq!(edits(&journal(&lab).await).len(), after_first.len());
    Ok(())
}

// ------------------------------------------------------------------ autonomous messages

// exigence: NSO-OPS-ALARME-17
#[tokio::test]
async fn tl1b_autonomous_alarm_becomes_an_alarm_notification_with_mapped_severity() -> R {
    let lab = Lab::start(Spec::default()).await?;
    let backend = lab.open().await?;
    let mut stream = guard(backend.notifications(std::slice::from_ref(&lab.device))).await??;

    let (critical, minor) = (
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
    );
    dbg(lab
        .sim
        .emit_autonomous("REPT ALM", &[format!("{critical},CR,LOS,loss of signal")])
        .await)?;
    dbg(lab
        .sim
        .emit_autonomous("REPT ALM", &[format!("{minor},MN,TEMP,high temperature")])
        .await)?;

    let mut received = Vec::new();
    for _ in 0..2 {
        let item = guard(stream.next())
            .await?
            .ok_or("the stream ended too early")??;
        received.push(item);
    }
    let [first, second] = received.as_slice() else {
        return Err("two notifications expected".into());
    };
    assert_eq!(first.device, lab.device);
    assert_eq!(first.kind, NotificationKind::Alarm);
    assert_eq!(first.severity, NotificationSeverity::Critical);
    assert!(
        first.native_text.contains(&critical) || first.payload_json.contains(&critical),
        "{first:?}"
    );
    assert_eq!(second.kind, NotificationKind::Alarm);
    assert_eq!(second.severity, NotificationSeverity::Minor);
    assert!(
        second.native_text.contains(&minor) || second.payload_json.contains(&minor),
        "{second:?}"
    );
    assert!(first.sequence < second.sequence, "increasing sequence");
    Ok(())
}

// exigence: NSO-DEVICE-NOTIF-02
#[tokio::test]
async fn tl1b_autonomous_config_change_message_becomes_config_change() -> R {
    let lab = Lab::start(Spec::default()).await?;
    let backend = lab.open().await?;
    let mut stream = guard(backend.notifications(std::slice::from_ref(&lab.device))).await??;
    let aid = format!("FAC-{}", random_hex(3)?);
    dbg(lab
        .sim
        .emit_autonomous("REPT EVT CFG", &[format!("{aid},CHANGED,by-operator")])
        .await)?;
    let item = guard(stream.next())
        .await?
        .ok_or("the stream ended too early")??;
    assert_eq!(item.device, lab.device);
    assert_eq!(item.kind, NotificationKind::ConfigChange);
    assert!(
        item.native_text.contains(&aid) || item.payload_json.contains(&aid),
        "{item:?}"
    );
    Ok(())
}

// ------------------------------------------------------------------ transports and sessions

// exigence: NSO-DEVICE-HOSTKEY-01
#[tokio::test]
async fn tl1b_runs_over_tcp_and_over_ssh() -> R {
    let (seeded, fresh) = (
        format!("FAC-{}", random_hex(3)?),
        format!("FAC-{}", random_hex(3)?),
    );

    // SSH: the key of the host must match the fingerprint of the profile.
    let lab = Lab::start(Spec {
        inventory: vec![seed(&seeded, "ns", "up", 1)],
        ..Spec::default()
    })
    .await?;
    let backend = lab.open().await?;
    read_write_scenario(&backend, &lab.device, &seeded, &fresh).await?;
    let sent = journal(&lab).await;
    assert!(
        edits(&sent)
            .iter()
            .any(|c| c.verb == "ENT-PORT" && c.aid == fresh),
        "{sent:?}"
    );
    let wrong = format!("SHA256:{}", random_hex(16)?);
    for fingerprint in [Some(wrong), None] {
        let other = Lab::start(Spec::default()).await?;
        let (_, result) = other.connect_with(&other.settings(), fingerprint).await?;
        assert!(result.is_err(), "an unverified host key must be refused");
        let seen = journal(&other).await;
        assert!(
            seen.is_empty(),
            "no login before the key is verified: {seen:?}"
        );
    }

    // Plain TCP: the same results on the same mapping.
    let files = Files::new(None)?;
    let (user, password, tid) = (
        format!("user-{}", random_hex(3)?),
        format!("pw-{}", random_hex(8)?),
        format!("TID-{}", random_hex(3)?),
    );
    let server = MiniServer::start(
        &user,
        &password,
        &tid,
        &[(
            seeded.clone(),
            format!("{seeded},name=ns,admin-state=up,speed=1"),
        )],
    )
    .await?;
    let device = format!("dev-{}", random_hex(3)?);
    let tcp = builtin::create(BuiltinKind::Tl1)?;
    let target = server.target(&device, &files.settings("tcp", &tid));
    guard(tcp.connect(&target, &credentials(&user, &password))).await??;
    read_write_scenario(&tcp, &device, &seeded, &fresh).await?;
    let sent = server.journal();
    assert!(
        sent.first()
            .is_some_and(|l| l.starts_with("ACT-USER:") && l.ends_with("********")),
        "{sent:?}"
    );
    assert!(
        edits(&sent)
            .iter()
            .any(|c| c.verb == "ENT-PORT" && c.aid == fresh),
        "{sent:?}"
    );
    assert!(sent.iter().all(|l| !l.contains(&password)), "{sent:?}");
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn tl1b_keepalive_and_reconnect_after_a_closed_session() -> R {
    // Keepalive: the adapter talks to an idle device by itself.
    let idle = Lab::start(Spec {
        keepalive_ms: Some(50),
        ..Spec::default()
    })
    .await?;
    let _held = idle.open().await?;
    let sent = wait_until(&idle, |j| {
        j.iter()
            .any(|l| Cmd::parse(l).is_some_and(|c| c.verb != "ACT-USER"))
    })
    .await?;
    assert_eq!(count_logins(&sent), 1, "{sent:?}");

    // Reconnect: the device cuts the session while answering; the next calls log in again.
    let aid = format!("FAC-{}", random_hex(3)?);
    let lab = Lab::start(Spec {
        inventory: vec![seed(&aid, "ns", "up", 1)],
        ..Spec::default()
    })
    .await?;
    let backend = lab.open().await?;
    lab.config(&backend).await?;
    lab.sim.inject(SimulatedFailure::SessionCut).await;
    let text = match guard(backend.get_config(&lab.device, &[])).await? {
        Ok(text) => text,
        Err(_) => guard(backend.get_config(&lab.device, &[])).await??,
    };
    assert!(text.contains(&aid), "{text}");
    let sent = journal(&lab).await;
    assert!(
        count_logins(&sent) >= 2,
        "a new TL1 login is expected: {sent:?}"
    );

    let fresh = format!("FAC-{}", random_hex(3)?);
    guard(apply(
        &backend,
        &lab.device,
        &[create_port(&fresh, "nf", "up", 0)],
    ))
    .await???;
    let config = lab.config(&backend).await?;
    assert!(aids(&config).contains(&fresh), "{config}");
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tl1b_commands_are_serialized_per_session() -> R {
    let (files, aid) = (Files::new(None)?, format!("FAC-{}", random_hex(3)?));
    let (user, password, tid) = (
        format!("user-{}", random_hex(3)?),
        format!("pw-{}", random_hex(8)?),
        format!("TID-{}", random_hex(3)?),
    );
    let server = MiniServer::start(
        &user,
        &password,
        &tid,
        &[(aid.clone(), format!("{aid},name=ns,admin-state=up,speed=1"))],
    )
    .await?;
    let device = format!("dev-{}", random_hex(3)?);
    let backend = builtin::create(BuiltinKind::Tl1)?;
    let target = server.target(&device, &files.settings("tcp", &tid));
    guard(backend.connect(&target, &credentials(&user, &password))).await??;

    // Several callers at once on one session.
    let mut set = tokio::task::JoinSet::new();
    for index in 0..6 {
        let (backend, device) = (Arc::clone(&backend), device.clone());
        set.spawn(async move {
            if index % 2 == 0 {
                backend.get_config(&device, &[]).await
            } else {
                backend.fingerprint(&device).await.map(|f| f.value)
            }
        });
    }
    let mut answers = Vec::new();
    while let Some(joined) = guard(set.join_next()).await? {
        answers.push(joined??);
    }
    assert_eq!(answers.len(), 6);
    assert!(
        answers.iter().all(|a| !a.is_empty()),
        "every caller got its own answer: {answers:?}"
    );
    let retrieves = server
        .journal()
        .iter()
        .filter_map(|l| Cmd::parse(l))
        .filter(|c| c.verb.starts_with("RTRV-"))
        .count();
    assert!(retrieves >= 6, "{retrieves} retrieve commands");
    assert_eq!(
        server.state.max_pending.load(Ordering::SeqCst),
        1,
        "a second command was sent while one was waiting for its answer"
    );
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn tl1b_timeout_during_edit_gives_an_uncertain_effect() -> R {
    let aid = format!("FAC-{}", random_hex(3)?);
    let lab = Lab::start(Spec {
        timeout_ms: Some(500),
        ..Spec::default()
    })
    .await?;
    let backend = lab.open().await?;
    let (tx, plan) = prepare(
        &backend,
        &lab.device,
        &[create_port(&aid, "nx", "up", 0)],
        false,
    )
    .await?;
    // The device receives the command, then stays silent past the end of the command timeout.
    lab.sim
        .inject(SimulatedFailure::TerminatorDelay {
            duration: Duration::from_secs(3),
        })
        .await;
    let error = err_of(commit(&backend, &lab.device, &tx, &plan).await?)?;
    assert_eq!(error.effect(), AdapterEffect::Uncertain, "{error}");
    let sent = edits(&journal(&lab).await);
    assert_eq!(
        sent.iter().filter(|c| c.verb == "ENT-PORT").count(),
        1,
        "the command that timed out must not be sent again blindly: {sent:?}"
    );
    Ok(())
}

// ------------------------------------------------------------------ settings, secrets, fingerprint

// exigence: NSO-DEVICE-NEDID-07
#[tokio::test]
async fn tl1b_settings_validation_refuses_unknown_keys() -> R {
    let lab = Lab::start(Spec::default()).await?;
    let unknown = format!("bogus-{}", random_hex(3)?);
    let mut with_unknown = lab.settings();
    with_unknown[&unknown] = json!(1);
    let mut bad_transport = lab.settings();
    bad_transport["transport"] = json!("carrier-pigeon");
    let mut no_mapping = lab.settings();
    if let Some(map) = no_mapping.as_object_mut() {
        map.remove("mapping_file");
    }
    let mut bad_type = lab.settings();
    bad_type["command_timeout_ms"] = json!("soon");

    for (settings, offender) in [
        (with_unknown, unknown.as_str()),
        (bad_transport, "transport"),
        (no_mapping, "mapping_file"),
        (bad_type, "command_timeout_ms"),
    ] {
        let fingerprint = Some(lab.sim.host_key_fingerprint().to_owned());
        let (_, result) = lab.connect_with(&settings, fingerprint).await?;
        let error = err_of(result)?;
        assert!(
            matches!(error, AdapterError::Validation { .. }),
            "{error:?}"
        );
        assert!(
            error.to_string().contains(offender),
            "{offender} is not named: {error}"
        );
        assert_eq!(error.effect(), AdapterEffect::Unchanged);
    }
    let seen = journal(&lab).await;
    assert!(
        seen.is_empty(),
        "nothing is sent for a refused profile: {seen:?}"
    );

    // The same profile without the faulty key is accepted.
    assert!(lab.open().await.is_ok());
    Ok(())
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn tl1b_sensitive_values_are_masked_in_plan_and_journal_but_sent() -> R {
    init_logs();
    let lab = Lab::start(Spec::default()).await?;
    let backend = lab.open().await?;
    let aid = format!("FAC-{}", random_hex(3)?);
    let secret = format!("S3cr3t-{}", random_hex(8)?);
    let changes = [create_with(
        &aid,
        json!({ "name": "nv", "admin-state": "up", "password": secret }),
        0,
    )];
    let (tx, plan) = prepare(&backend, &lab.device, &changes, false).await?;
    assert!(plan.plan.iter().any(|s| s.sensitive), "{plan:?}");
    for step in &plan.plan {
        if step.sensitive {
            assert_eq!(step.display_text(), "***");
        }
        assert!(!step.display_text().contains(&secret));
    }
    assert!(!format!("{plan:?}").contains(&secret), "Debug of the plan");

    // The device receives the real value; nothing of NOS shows it.
    guard(backend.commit(&lab.device, &tx, &plan.token)).await??;
    let sent = edits(&journal(&lab).await);
    let ent = sent
        .iter()
        .find(|c| c.verb == "ENT-PORT" && c.aid == aid)
        .ok_or("no creation was sent")?;
    assert!(
        ent.params.contains(&format!("password={secret}")),
        "the device must get the real value: {ent:?}"
    );
    let output = logs();
    assert!(!output.contains(&secret), "the secret reached the logs");
    assert!(
        !output.contains(&lab.password),
        "the login password reached the logs"
    );
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-01
#[tokio::test]
async fn tl1b_fingerprint_hashes_the_retrieved_configuration() -> R {
    let aid = format!("FAC-{}", random_hex(3)?);
    let make = |time: &str, name: &str| -> R<Spec> {
        Ok(Spec {
            inventory: vec![
                seed(&aid, name, "up", 9),
                ("RTRV-PORT:ZZ-TIME".to_owned(), vec![format!("TIME={time}")]),
            ],
            ..Spec::default()
        })
    };
    let name = format!("n{}", random_hex(3)?);
    let first = Lab::start(make("2026-01-01", &name)?).await?;
    let second = Lab::start(make("2031-12-31", &name)?).await?;
    let third = Lab::start(make("2026-01-01", &format!("m{}", random_hex(3)?))?).await?;

    let backend = first.open().await?;
    let a = guard(backend.fingerprint(&first.device)).await??;
    assert_eq!(a.kind, FingerprintKind::HashOfConfig);
    assert!(has_sha256(&a.value), "not a SHA-256: {}", a.value);
    let again = guard(backend.fingerprint(&first.device)).await??;
    assert_eq!(a.value, again.value, "the fingerprint is stable");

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

// exigence: NSO-DEVICE-ACTION-03
#[tokio::test]
async fn tl1b_actions_run_declared_commands() -> R {
    let port = format!("FAC-{}", random_hex(3)?);
    let (rx, tx) = (random_number()?, random_number()?);
    let path = "/example-tl1:read-counters";
    let actions = json!({
        path: {
            "verb": "RTRV-STATS",
            "aid": "{port}",
            "params": [],
            "inputs": { "port": "^[A-Za-z0-9-]{1,32}$" },
            "output": "^[^,]+,rx=(?P<rx>\\d+),tx=(?P<tx>\\d+)$"
        }
    });
    let lab = Lab::start(Spec {
        inventory: vec![(
            format!("RTRV-STATS:{port}"),
            vec![format!("{port},rx={rx},tx={tx}")],
        )],
        actions: Some(actions),
        ..Spec::default()
    })
    .await?;
    let backend = lab.open().await?;

    let input = json!({ "example-tl1:input": { "port": port } }).to_string();
    let output = guard(backend.action(&lab.device, path, &input)).await??;
    let value: Value = serde_json::from_str(&output)?;
    assert_eq!(
        find_key(&value, "rx").map(scalar),
        Some(rx.to_string()),
        "{output}"
    );
    assert_eq!(
        find_key(&value, "tx").map(scalar),
        Some(tx.to_string()),
        "{output}"
    );
    let sent = journal(&lab).await;
    assert_eq!(
        sent.iter()
            .filter_map(|l| Cmd::parse(l))
            .filter(|c| c.verb == "RTRV-STATS" && c.aid == port)
            .count(),
        1,
        "{sent:?}"
    );

    // Refused before anything is sent: forbidden characters, missing or extra argument.
    let before = journal(&lab).await;
    for bad in [
        json!({ "example-tl1:input": { "port": "FAC-1;ACT-USER" } }),
        json!({ "example-tl1:input": { "port": "a:b" } }),
        json!({ "example-tl1:input": { "port": "a\nb" } }),
        json!({ "example-tl1:input": {} }),
        json!({ "example-tl1:input": { "port": port, "extra": "x" } }),
    ] {
        let result = guard(backend.action(&lab.device, path, &bad.to_string())).await?;
        assert!(result.is_err(), "{bad} must be refused");
    }
    // An action that is not declared is not supported.
    let unknown = json!({ "example-tl1:input": {} }).to_string();
    let result = guard(backend.action(&lab.device, "/example-tl1:nosuch", &unknown)).await?;
    let error = err_of(result)?;
    assert!(
        matches!(error, AdapterError::NotSupported { .. }),
        "{error:?}"
    );
    assert_eq!(
        before,
        journal(&lab).await,
        "a refused action sends nothing"
    );
    Ok(())
}

// ------------------------------------------------------------------ package and mapping file

// exigence: NSO-DEVICE-NEDID-04
#[tokio::test]
async fn tl1b_builtin_package_with_kind_tl1_loads_its_mapping_from_the_package() -> R {
    let lab = Lab::start(Spec::default()).await?;
    let temp = TempDir::new()?;
    let name = format!("tl{}", random_hex(3)?);
    let package = temp.0.join("packages").join(&name);
    let yang = write_model(&package)?;
    std::fs::create_dir_all(temp.0.join("state"))?;
    std::fs::write(package.join("tl1.yaml"), mapping_text(&lab.files.name))?;
    std::fs::write(package.join("README.md"), format!("# {name}\n"))?;
    std::fs::write(
        package.join("adapter.yaml"),
        format!(
            "name: {name}\nversion: 0.1.0\nprotocol: nos.adapter.v1\nruntime:\n  type: builtin\n  kind: tl1\nyang_dir: yang\n"
        ),
    )?;

    let catalog = AdapterCatalog::scan(&temp.0.join("packages"))?;
    let loaded = catalog.get(&name).ok_or("the package is in the catalog")?;
    assert_eq!(
        loaded.manifest.runtime,
        RuntimeSpec::Builtin {
            kind: BuiltinKind::Tl1
        }
    );
    let mapping = loaded.root.join("tl1.yaml");
    assert!(mapping.is_file());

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
    assert_eq!(caps.rollback, RollbackStrategy::InverseCommands);
    let report = supervisor
        .status()
        .into_iter()
        .find(|r| r.name == name)
        .ok_or("no status report")?;
    assert_eq!(report.status, AdapterStatus::Running);
    assert!(report.pid.is_none(), "a built-in adapter has no process");

    // The served backend is the real TL1 adapter: its mapping comes from the package folder.
    let mut settings = lab.settings();
    settings["mapping_file"] = json!(mapping.to_string_lossy());
    settings["yang_dir"] = json!(yang.to_string_lossy());
    let target = lab.target(&settings, Some(lab.sim.host_key_fingerprint().to_owned()));
    guard(served.connect(&target, &lab.credentials())).await??;
    let aid = format!("FAC-{}", random_hex(3)?);
    guard(apply(
        &served,
        &lab.device,
        &[create_port(&aid, "np", "up", 0)],
    ))
    .await???;
    let text = guard(served.get_config(&lab.device, &[])).await??;
    assert!(text.contains(&aid), "{text}");
    supervisor.stop_all().await;
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn tl1b_mapping_file_refuses_unknown_keys_and_unknown_verbs_templates() -> R {
    let base = mapping_text("example-tl1");
    let unknown_key = format!("unexpected_key_{}", random_hex(3)?);
    let cases: Vec<(String, &str)> = vec![
        // An unknown key at the top level and inside a resource.
        (format!("{base}{unknown_key}: 1\n"), unknown_key.as_str()),
        (
            base.replace("    delete: {", "    remove_it: {"),
            "remove_it",
        ),
        // A placeholder that is neither the key nor a leaf of the resource.
        (
            base.replace("name={name}", "name={bogus_leaf}"),
            "bogus_leaf",
        ),
        // A verb that would smuggle a second command.
        (
            base.replace("verb: ENT-PORT", "verb: 'ENT-PORT;ACT-USER'"),
            "ENT-PORT",
        ),
        // An unknown kind of autonomous message.
        (base.replace("kind: ALARM", "kind: BOGUSKIND"), "BOGUSKIND"),
    ];
    for (mapping, offender) in cases {
        assert_ne!(mapping, base, "the case must change the mapping");
        let lab = Lab::start(Spec {
            mapping: Some(mapping),
            ..Spec::default()
        })
        .await?;
        let fingerprint = Some(lab.sim.host_key_fingerprint().to_owned());
        let (_, result) = lab.connect_with(&lab.settings(), fingerprint).await?;
        let error = err_of(result)?;
        assert!(
            matches!(error, AdapterError::Validation { .. }),
            "{error:?}"
        );
        assert!(
            error.to_string().contains(offender),
            "{offender} is not named: {error}"
        );
        let seen = journal(&lab).await;
        assert!(
            seen.is_empty(),
            "nothing is sent for a refused mapping: {seen:?}"
        );
    }

    // The unchanged mapping is accepted.
    let lab = Lab::start(Spec {
        mapping: Some(base),
        ..Spec::default()
    })
    .await?;
    assert!(lab.open().await.is_ok());
    Ok(())
}
