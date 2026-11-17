//! Locked tests of WP1105T: the supervisor of adapter processes (`nos_adapter::supervisor`).
//!
//! Every test launches the real `nos-mock-adapter` binary as a child process of the supervisor,
//! either directly (hard link of the binary inside the adapter package) or through a tiny shell
//! launcher that records its process identifier and then replaces itself with the binary
//! (`exec`, so the recorded identifier is the adapter's). Adapter names, devices, transaction
//! identifiers and tokens are random per run. Waits are on events (a status, a process
//! disappearing, a line in the journal) with a wide guard delay, never on a measured duration.
//! The supervisor's journal is the set of `tracing` events of the `nos_adapter` target, captured
//! by a global subscriber.
//!
//! Choices made where the contract is silent (also listed in the report):
//! - `ensure_running` returns `AdapterError::StartFailed` when the adapter cannot be brought to
//!   `Running`; a later restart is then scheduled in the background until `Failed`;
//! - an adapter in `Failed` is never relaunched and `ensure_running` keeps answering `StartFailed`;
//! - after `stop` the report shows `Stopped` and no process identifier.

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use nos_adapter::backend::{Change, ChangeOp, ConnectionTarget};
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::{AdapterEffect, AdapterError};
use nos_adapter::package::AdapterCatalog;
use nos_adapter::protocol::{RPC_DEADLINES, RpcDeadlines};
use nos_adapter::supervisor::{
    AdapterStatus, AdapterStatusReport, AdapterSupervisor, SupervisorConfig, restart_delay,
};
use serde_json::{Value, json};
use tracing_subscriber::layer::SubscriberExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(10);

// ------------------------------------------------------------------ helpers: random, files

/// `n` random bytes rendered in lowercase hexadecimal (read from the system random source).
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

/// The error of a result whose success type is not `Debug`.
fn err_of<T>(result: Result<T, AdapterError>) -> R<AdapterError> {
    match result {
        Ok(_) => Err("expected an error, got success".into()),
        Err(e) => Ok(e),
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

/// Process identifiers recorded one per line in `path` (empty when the file does not exist).
fn recorded_pids(path: &Path) -> Vec<u32> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

fn line_count(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .map(|t| t.lines().count())
        .unwrap_or(0)
}

/// Environment of a live process, read from `/proc`.
fn process_environment(pid: u32) -> R<BTreeMap<String, String>> {
    let raw = std::fs::read(format!("/proc/{pid}/environ"))?;
    let mut map = BTreeMap::new();
    for entry in raw.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let text = String::from_utf8_lossy(entry).into_owned();
        let (key, value) = text.split_once('=').ok_or("malformed environment entry")?;
        map.insert(key.to_owned(), value.to_owned());
    }
    Ok(map)
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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

/// Installs the global subscriber that feeds the journal (once per test binary).
fn init_journal() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(journal_buffer().clone())
                    .with_ansi(false),
            )
            .with(
                tracing_subscriber::filter::Targets::new()
                    .with_target("nos_adapter", tracing::Level::TRACE),
            );
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

fn journal() -> String {
    String::from_utf8_lossy(&locked(&journal_buffer().0)).into_owned()
}

// ------------------------------------------------------------------ fixture: state, packages

/// A test directory (mode 0700, short path): `state/` for the supervisor, `packages/` for the
/// adapter catalog, plus side files (process identifiers, counters). Removed on drop, after
/// killing every process whose identifier a launcher recorded.
struct Env {
    root: PathBuf,
}

impl Env {
    fn new() -> R<Self> {
        let root = std::env::temp_dir().join(format!("ns{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&root)?;
        let env = Self { root };
        std::fs::create_dir(env.state())?;
        std::fs::create_dir(env.packages())?;
        Ok(env)
    }

    fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    fn packages(&self) -> PathBuf {
        self.root.join("packages")
    }

    fn side(&self, name: &str, ext: &str) -> PathBuf {
        self.root.join(format!("{name}.{ext}"))
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.state().join("adapters").join(format!("{name}.sock"))
    }

    /// Writes the package on disk (manifest, script, launcher, `yang/`, README).
    fn add(&self, pkg: &Pkg) -> R {
        let dir = self.packages().join(&pkg.name);
        std::fs::create_dir_all(dir.join("bin"))?;
        std::fs::create_dir_all(dir.join("yang"))?;
        // A package must ship at least one YANG module (WP1102T): a minimal valid one.
        std::fs::write(
            dir.join("yang").join("nos-sup-test.yang"),
            "module nos-sup-test {\n  yang-version 1.1;\n  namespace \"urn:nos:test:sup\";\n  prefix st;\n  container system { leaf name { type string; } }\n}\n",
        )?;
        std::fs::write(dir.join("README.md"), format!("# {}\n", pkg.name))?;
        let manifest = if pkg.builtin {
            format!(
                "name: {}\nversion: {}\nprotocol: nos.adapter.v1\nruntime:\n  type: builtin\n  kind: cli\nyang_dir: yang\n",
                pkg.name, pkg.version
            )
        } else {
            let script_path = dir.join("script.yaml");
            std::fs::write(&script_path, serde_json::to_string(&pkg.script())?)?;
            let executable = dir.join("bin").join("adapter");
            let args: Vec<String> = match &pkg.shell {
                None => {
                    link_or_copy(
                        Path::new(env!("CARGO_BIN_EXE_nos-mock-adapter")),
                        &executable,
                    )?;
                    vec![
                        "--script".to_owned(),
                        script_path.to_string_lossy().into_owned(),
                    ]
                }
                Some(body) => {
                    let body = body
                        .replace("{MOCK}", env!("CARGO_BIN_EXE_nos-mock-adapter"))
                        .replace("{SCRIPT}", &script_path.to_string_lossy())
                        .replace("{PIDS}", &self.side(&pkg.name, "pids").to_string_lossy())
                        .replace(
                            "{CHILDREN}",
                            &self.side(&pkg.name, "children").to_string_lossy(),
                        )
                        .replace(
                            "{COUNTER}",
                            &self.side(&pkg.name, "count").to_string_lossy(),
                        );
                    std::fs::write(&executable, format!("#!/bin/sh\n{body}\n"))?;
                    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755))?;
                    Vec::new()
                }
            };
            let env_map: BTreeMap<&str, &str> = pkg
                .runtime_env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            format!(
                "name: {}\nversion: {}\nprotocol: nos.adapter.v1\nruntime:\n  type: process\n  executable: bin/adapter\n  args: {}\n  env: {}\nyang_dir: yang\n",
                pkg.name,
                pkg.version,
                serde_json::to_string(&args)?,
                serde_json::to_string(&env_map)?,
            )
        };
        std::fs::write(dir.join("adapter.yaml"), manifest)?;
        Ok(())
    }

    fn catalog(&self) -> R<AdapterCatalog> {
        Ok(AdapterCatalog::scan(&self.packages())?)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        if let Ok(entries) = std::fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let path = entry.path();
                let recorded = path
                    .extension()
                    .is_some_and(|e| e == "pids" || e == "children");
                if recorded {
                    for pid in recorded_pids(&path) {
                        kill9(pid);
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn link_or_copy(from: &Path, to: &Path) -> R {
    if std::fs::hard_link(from, to).is_err() {
        std::fs::copy(from, to)?;
    }
    Ok(())
}

/// Description of an adapter package written by [`Env::add`].
struct Pkg {
    name: String,
    version: String,
    devices: Vec<String>,
    chaos: Value,
    /// Body of a shell launcher (`{MOCK}`, `{SCRIPT}`, `{PIDS}`, `{CHILDREN}`, `{COUNTER}`
    /// are replaced); `None` runs the mock binary directly.
    shell: Option<String>,
    runtime_env: Vec<(String, String)>,
    builtin: bool,
}

impl Pkg {
    fn new(prefix: &str) -> R<Self> {
        Ok(Self {
            name: format!("{prefix}{}", random_hex(4)?),
            version: "0.1.0".to_owned(),
            devices: Vec::new(),
            chaos: json!({}),
            shell: None,
            runtime_env: Vec::new(),
            builtin: false,
        })
    }

    fn builtin(prefix: &str) -> R<Self> {
        let mut pkg = Self::new(prefix)?;
        pkg.builtin = true;
        Ok(pkg)
    }

    fn devices(mut self, devices: &[&str]) -> Self {
        self.devices = devices.iter().map(|d| (*d).to_owned()).collect();
        self
    }

    fn chaos(mut self, chaos: Value) -> Self {
        self.chaos = chaos;
        self
    }

    fn shell(mut self, body: &str) -> Self {
        self.shell = Some(body.to_owned());
        self
    }

    /// Shell launcher that records its pid and then becomes the mock adapter.
    fn recorded(self) -> Self {
        self.shell("echo $$ >> '{PIDS}'\nexec '{MOCK}' --script '{SCRIPT}'")
    }

    fn version(mut self, version: &str) -> Self {
        self.version = version.to_owned();
        self
    }

    fn runtime_env(mut self, key: &str, value: &str) -> Self {
        self.runtime_env.push((key.to_owned(), value.to_owned()));
        self
    }

    /// The `nos-mock-adapter` script of this package.
    fn script(&self) -> Value {
        let devices: serde_json::Map<String, Value> = self
            .devices
            .iter()
            .map(|d| {
                (
                    d.clone(),
                    json!({ "config": { "example:system": { "name": d } }, "state": {} }),
                )
            })
            .collect();
        json!({
            "capabilities": {
                "atomic_commit": true, "rollback": "native", "fingerprint": "hash_of_config",
                "fingerprint_cheap": true, "notifications": true, "state_data": true, "actions": true
            },
            "devices": devices,
            "chaos": self.chaos,
        })
    }
}

/// Supervisor configuration with very short restart delays; health checks effectively off.
fn config(env: &Env) -> SupervisorConfig {
    SupervisorConfig {
        state_directory: env.state(),
        health_interval: Duration::from_secs(3600),
        restart_initial: Duration::from_millis(1),
        restart_max: Duration::from_millis(8),
        stop_timeout: Duration::from_millis(500),
        ..SupervisorConfig::default()
    }
}

async fn start(env: &Env, cfg: SupervisorConfig) -> R<AdapterSupervisor> {
    Ok(guard(AdapterSupervisor::start(env.catalog()?, cfg)).await??)
}

fn report(sup: &AdapterSupervisor, name: &str) -> R<AdapterStatusReport> {
    sup.status()
        .into_iter()
        .find(|r| r.name == name)
        .ok_or_else(|| format!("no status report for {name}").into())
}

fn running_pid(sup: &AdapterSupervisor, name: &str) -> R<u32> {
    let r = report(sup, name)?;
    assert_eq!(
        r.status,
        AdapterStatus::Running,
        "adapter {name} not running"
    );
    Ok(r.pid.ok_or("running adapter without a pid")?)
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

fn credentials() -> R<Credentials> {
    let mut c = Credentials::with_username(format!("user-{}", random_hex(3)?));
    c.insert_secret("password", format!("pw-{}", random_hex(8)?).into_bytes());
    Ok(c)
}

fn rename(value: &str) -> Change {
    Change {
        path: "/example:system/name".to_owned(),
        op: ChangeOp::Replace,
        value_json: format!("\"{value}\""),
        order: 0,
    }
}

// ------------------------------------------------------------------ lifecycle

// exigence: BRIEF-PROD-1
#[tokio::test]
async fn sup_starts_the_adapter_and_reports_running_after_describe() -> R {
    // Part 1: an adapter that never answers `Describe` is `Starting`, never `Running`.
    let env = Env::new()?;
    let hung = Pkg::new("h")?.chaos(json!({ "never_listen": true }));
    env.add(&hung)?;
    let cfg = SupervisorConfig {
        startup_timeout: Duration::from_millis(1500),
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;
    let finished = AtomicBool::new(false);
    let seen = Mutex::new(Vec::new());
    let (outcome, ()) = tokio::join!(
        async {
            let r = sup.ensure_running(&hung.name).await;
            finished.store(true, Ordering::SeqCst);
            r
        },
        async {
            while !finished.load(Ordering::SeqCst) {
                if let Ok(r) = report(&sup, &hung.name) {
                    locked(&seen).push(r.status);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    );
    err_of(outcome)?;
    let seen = locked(&seen).clone();
    assert!(
        seen.contains(&AdapterStatus::Starting),
        "status never showed Starting: {seen:?}"
    );
    assert!(
        !seen.contains(&AdapterStatus::Running),
        "Running reported without a successful Describe: {seen:?}"
    );
    drop(sup);

    // Part 2: a working adapter becomes `Running` once `Describe` succeeded.
    let env = Env::new()?;
    let good = Pkg::new("g")?;
    env.add(&good)?;
    let sup = start(&env, config(&env)).await?;
    let backend = guard(sup.ensure_running(&good.name)).await??;
    let caps = guard(backend.describe()).await??;
    assert_eq!(caps.protocol_version, 1);
    assert_eq!(caps.adapter_name, good.name);
    let r = report(&sup, &good.name)?;
    assert_eq!(r.status, AdapterStatus::Running);
    assert!(r.pid.is_some_and(pid_alive));
    assert_eq!(r.restarts, 0);
    sup.stop_all().await;
    Ok(())
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn sup_launches_without_shell_with_exactly_the_documented_environment() -> R {
    let env = Env::new()?;
    let pkg = Pkg::new("e")?.runtime_env("ADAPTER_DATA_DIR", "$PACKAGE_DIR/data");
    env.add(&pkg)?;
    let sup = start(&env, config(&env)).await?;
    guard(sup.ensure_running(&pkg.name)).await??;
    let pid = running_pid(&sup, &pkg.name)?;

    let vars = process_environment(pid)?;
    let keys: Vec<&str> = vars.keys().map(String::as_str).collect();
    let mut expected = vec![
        "ADAPTER_DATA_DIR",
        "LANG",
        "NOS_ADAPTER_NAME",
        "NOS_ADAPTER_PROTOCOL",
        "NOS_ADAPTER_SOCKET",
        "NOS_ADAPTER_TOKEN",
        "PATH",
    ];
    expected.sort_unstable();
    assert_eq!(
        keys, expected,
        "the environment must hold exactly these variables"
    );
    assert_eq!(vars["NOS_ADAPTER_NAME"], pkg.name);
    assert_eq!(vars["NOS_ADAPTER_PROTOCOL"], "nos.adapter.v1");
    assert_eq!(vars["LANG"], "C.UTF-8");
    assert_eq!(
        vars["NOS_ADAPTER_SOCKET"],
        env.socket(&pkg.name).to_string_lossy()
    );
    assert!(vars["NOS_ADAPTER_SOCKET"].len() <= 107);
    assert!(
        is_hex64(&vars["NOS_ADAPTER_TOKEN"]),
        "token must be 64 hex characters"
    );
    assert!(
        vars["PATH"]
            .split(':')
            .all(|entry| entry.starts_with('/') && entry != "."),
        "PATH must hold absolute directories only: {}",
        vars["PATH"]
    );
    let package_dir = std::fs::canonicalize(env.packages().join(&pkg.name))?;
    assert_eq!(
        vars["ADAPTER_DATA_DIR"],
        format!("{}/data", package_dir.display()),
        "$PACKAGE_DIR must be expanded"
    );

    // No shell in between: the process is the executable itself, with its own arguments.
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline"))?;
    let args: Vec<String> = cmdline
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    assert!(
        args.first().is_some_and(|a| a.ends_with("bin/adapter")),
        "the process must be the package executable, got {args:?}"
    );
    assert_eq!(args.get(1).map(String::as_str), Some("--script"));
    sup.stop_all().await;
    Ok(())
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn sup_token_is_random_per_launch_and_masked_in_logs() -> R {
    init_journal();
    let env = Env::new()?;
    let pkg = Pkg::new("t")?.chaos(json!({ "print_secrets_to_stdout": true }));
    env.add(&pkg)?;
    let sup = start(&env, config(&env)).await?;

    guard(sup.ensure_running(&pkg.name)).await??;
    let first = process_environment(running_pid(&sup, &pkg.name)?)?["NOS_ADAPTER_TOKEN"].clone();
    guard(sup.stop(&pkg.name)).await??;
    guard(sup.ensure_running(&pkg.name)).await??;
    let second = process_environment(running_pid(&sup, &pkg.name)?)?["NOS_ADAPTER_TOKEN"].clone();

    assert!(
        is_hex64(&first) && is_hex64(&second),
        "tokens are 64 hex characters"
    );
    assert_ne!(first, second, "each launch gets its own token");

    // The adapter printed `token=<value>` on stdout at each launch: it must be journaled masked.
    wait_until("two masked token lines in the journal", || {
        (journal().matches("token=***").count() >= 2).then_some(())
    })
    .await?;
    let text = journal();
    assert!(
        !text.contains(&first),
        "first token leaked into the journal"
    );
    assert!(
        !text.contains(&second),
        "second token leaked into the journal"
    );
    sup.stop_all().await;
    Ok(())
}

// ------------------------------------------------------------------ socket directory

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn sup_socket_directory_is_0700_and_refused_if_wrong_mode_or_symlink() -> R {
    // Created: mode 0700.
    let env = Env::new()?;
    let sup = start(&env, config(&env)).await?;
    let meta = std::fs::symlink_metadata(env.state().join("adapters"))?;
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    drop(sup);

    // Existing with open permissions: refused.
    for mode in [0o755, 0o770, 0o777, 0o701] {
        let env = Env::new()?;
        let dir = env.state().join("adapters");
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))?;
        let result = guard(AdapterSupervisor::start(
            AdapterCatalog::new(),
            config(&env),
        ))
        .await?;
        assert!(result.is_err(), "mode {mode:o} must be refused");
    }

    // A symbolic link in place of the directory: refused, even to a 0700 directory.
    let env = Env::new()?;
    let elsewhere = env.root.join("elsewhere");
    std::fs::DirBuilder::new().mode(0o700).create(&elsewhere)?;
    symlink(&elsewhere, env.state().join("adapters"))?;
    let result = guard(AdapterSupervisor::start(
        AdapterCatalog::new(),
        config(&env),
    ))
    .await?;
    assert!(result.is_err(), "a symbolic link must be refused");
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn sup_removes_stale_sockets_at_start() -> R {
    let env = Env::new()?;
    let pkg = Pkg::new("s")?;
    env.add(&pkg)?;
    let dir = env.state().join("adapters");
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let other = dir.join(format!("old{}.sock", random_hex(3)?));
    let own = env.socket(&pkg.name);
    for path in [&other, &own] {
        // A bound-then-dropped listener leaves a real, unowned socket file behind.
        drop(std::os::unix::net::UnixListener::bind(path)?);
        assert!(path.exists());
    }
    let note = dir.join("note.txt");
    std::fs::write(&note, "keep")?;

    let sup = start(&env, config(&env)).await?;
    assert!(
        !other.exists(),
        "stale socket of a previous run must be removed"
    );
    assert!(
        !own.exists(),
        "stale socket of this adapter must be removed"
    );
    assert!(note.exists(), "files that are not sockets are left alone");

    // The adapter can bind its own socket path afterwards.
    guard(sup.ensure_running(&pkg.name)).await??;
    assert!(own.exists());
    sup.stop_all().await;
    Ok(())
}

// ------------------------------------------------------------------ restarts

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn sup_restart_delay_doubles_and_is_capped() -> R {
    let initial = Duration::from_secs(1);
    let max = Duration::from_secs(60);
    let expected = [1, 2, 4, 8, 16, 32, 60, 60, 60];
    for (i, secs) in expected.iter().enumerate() {
        let attempt = u32::try_from(i + 1)?;
        assert_eq!(
            restart_delay(attempt, initial, max),
            Duration::from_secs(*secs),
            "attempt {attempt}"
        );
    }
    // No overflow on absurd attempt numbers.
    assert_eq!(restart_delay(64, initial, max), max);
    assert_eq!(restart_delay(1000, initial, max), max);
    assert_eq!(restart_delay(u32::MAX, initial, max), max);
    // Other bases and caps.
    let ms = Duration::from_millis;
    let steps: Vec<Duration> = (1..=6)
        .map(|a| restart_delay(a, ms(100), ms(1000)))
        .collect();
    assert_eq!(
        steps,
        vec![ms(100), ms(200), ms(400), ms(800), ms(1000), ms(1000)]
    );
    // An initial delay above the cap is capped.
    assert_eq!(restart_delay(1, Duration::from_secs(90), max), max);
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn sup_restarts_a_crashed_adapter_and_counts_restarts() -> R {
    let env = Env::new()?;
    let device = format!("d{}", random_hex(3)?);
    let pkg = Pkg::new("c")?
        .devices(&[&device])
        .chaos(json!({ "crash_on_call": "GetConfig", "crash_exit_code": 7 }));
    env.add(&pkg)?;
    let sup = start(&env, config(&env)).await?;

    let backend = guard(sup.ensure_running(&pkg.name)).await??;
    let first_pid = running_pid(&sup, &pkg.name)?;
    guard(backend.connect(&target(&device), &credentials()?)).await??;
    // The scripted crash: the adapter exits while serving this call.
    let call = guard(backend.get_config(&device, &[])).await?;
    assert!(call.is_err(), "the call during the crash must fail");

    let second_pid = wait_until("restarted adapter running", || {
        let r = report(&sup, &pkg.name).ok()?;
        (r.restarts >= 1 && r.status == AdapterStatus::Running)
            .then_some(r.pid)
            .flatten()
    })
    .await?;
    assert_ne!(first_pid, second_pid, "a new process serves the adapter");
    wait_until("old process gone", || (!pid_alive(first_pid)).then_some(())).await?;
    assert_eq!(report(&sup, &pkg.name)?.restarts, 1);

    // Later calls are served by the new process.
    let backend = guard(sup.ensure_running(&pkg.name)).await??;
    guard(backend.ping()).await??;
    let caps = guard(backend.describe()).await??;
    assert_eq!(caps.adapter_name, pkg.name);
    sup.stop_all().await;
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn sup_marks_failed_after_five_consecutive_start_failures() -> R {
    let env = Env::new()?;
    // The launcher counts its launches and exits at once: every start fails.
    let pkg = Pkg::new("f")?.shell("echo x >> '{COUNTER}'\nexit 1");
    env.add(&pkg)?;
    let cfg = SupervisorConfig {
        max_start_failures: 5,
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;

    let first = err_of(guard(sup.ensure_running(&pkg.name)).await?)?;
    assert!(
        matches!(&first, AdapterError::StartFailed { adapter, .. } if *adapter == pkg.name),
        "unexpected error: {first:?}"
    );
    let failed = wait_until("failed status", || {
        let r = report(&sup, &pkg.name).ok()?;
        (r.status == AdapterStatus::Failed).then_some(r)
    })
    .await?;
    assert_eq!(
        line_count(&env.side(&pkg.name, "count")),
        5,
        "five launches, no more"
    );
    assert!(failed.pid.is_none());
    assert!(
        failed.last_error.as_deref().is_some_and(|e| !e.is_empty()),
        "Failed must carry the reason"
    );

    // No relaunch loop afterwards, and calls keep failing with the typed error.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let again = err_of(guard(sup.ensure_running(&pkg.name)).await?)?;
    assert!(matches!(again, AdapterError::StartFailed { .. }));
    assert_eq!(line_count(&env.side(&pkg.name, "count")), 5);
    assert_eq!(report(&sup, &pkg.name)?.status, AdapterStatus::Failed);
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn sup_start_timeout_when_the_adapter_never_listens() -> R {
    let env = Env::new()?;
    let pkg = Pkg::new("n")?
        .chaos(json!({ "never_listen": true }))
        .recorded();
    env.add(&pkg)?;
    let cfg = SupervisorConfig {
        startup_timeout: Duration::from_millis(400),
        max_start_failures: 1,
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;

    let e = err_of(guard(sup.ensure_running(&pkg.name)).await?)?;
    assert!(
        matches!(&e, AdapterError::StartFailed { adapter, .. } if *adapter == pkg.name),
        "unexpected error: {e:?}"
    );
    let pids = recorded_pids(&env.side(&pkg.name, "pids"));
    assert_eq!(pids.len(), 1, "one launch");
    wait_until("the silent process is killed", || {
        (!pid_alive(pids[0])).then_some(())
    })
    .await?;
    wait_until("failed status", || {
        (report(&sup, &pkg.name).ok()?.status == AdapterStatus::Failed).then_some(())
    })
    .await?;
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn sup_health_check_kills_an_unresponsive_adapter_and_restarts_it() -> R {
    let env = Env::new()?;
    let pkg = Pkg::new("u")?.chaos(json!({ "ignore_ping": true }));
    env.add(&pkg)?;
    let cfg = SupervisorConfig {
        health_interval: Duration::from_millis(50),
        health_failures_threshold: 3,
        rpc_deadlines: RpcDeadlines {
            ping: Duration::from_millis(100),
            ..RPC_DEADLINES
        },
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;

    guard(sup.ensure_running(&pkg.name)).await??;
    let first_pid = running_pid(&sup, &pkg.name)?;
    // Three `Ping`s without an answer: the process is killed, then relaunched.
    wait_until("process replaced after missed pings", || {
        let r = report(&sup, &pkg.name).ok()?;
        (r.restarts >= 1 && r.pid.is_some_and(|p| p != first_pid)).then_some(())
    })
    .await?;
    wait_until("unresponsive process killed", || {
        (!pid_alive(first_pid)).then_some(())
    })
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ output of the adapter

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn sup_stdout_flood_is_rate_limited_and_does_not_block_the_adapter() -> R {
    init_journal();
    let env = Env::new()?;
    let flood = 100_000_u64;
    let pkg = Pkg::new("o")?.chaos(json!({ "flood_stdout_lines": flood }));
    env.add(&pkg)?;
    let cfg = SupervisorConfig {
        max_log_lines_per_sec: 50,
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;

    let backend = guard(sup.ensure_running(&pkg.name)).await??;
    let pid = running_pid(&sup, &pkg.name)?;
    guard(backend.ping()).await??;
    // Every line of the flood is consumed: logged within the rate, or counted and dropped.
    let dropped = wait_until("the whole flood consumed", || {
        let r = report(&sup, &pkg.name).ok()?;
        let logged = journal().lines().filter(|l| l.contains("flood ")).count() as u64;
        (r.dropped_log_lines > 0 && r.dropped_log_lines + logged >= flood)
            .then_some((r.dropped_log_lines, logged))
    })
    .await?;
    assert!(dropped.0 > dropped.1, "most lines are dropped: {dropped:?}");
    assert!(
        dropped.1 < flood / 2,
        "the rate limit applies to the journal"
    );
    // The adapter was neither blocked nor killed.
    guard(backend.ping()).await??;
    let r = report(&sup, &pkg.name)?;
    assert_eq!(r.status, AdapterStatus::Running);
    assert_eq!(r.pid, Some(pid));
    assert_eq!(r.restarts, 0);
    sup.stop_all().await;
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn sup_output_lines_are_sanitized_and_bounded() -> R {
    init_journal();
    let env = Env::new()?;
    let tag = random_hex(4)?;
    let body = format!(
        "printf 'CTRL{tag}\\033[31mred\\007bell\\033[0m\\n'\n\
         printf 'LONG{tag}'; head -c 20000 /dev/zero | tr '\\000' 'y'; echo\n\
         exec '{{MOCK}}' --script '{{SCRIPT}}'"
    );
    let pkg = Pkg::new("z")?.shell(&body);
    env.add(&pkg)?;
    let cfg = SupervisorConfig {
        max_log_line_bytes: 256,
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;
    guard(sup.ensure_running(&pkg.name)).await??;

    let control = format!("CTRL{tag}");
    let long = format!("LONG{tag}");
    wait_until("the output lines in the journal", || {
        let text = journal();
        (text.contains(&control) && text.contains(&long)).then_some(())
    })
    .await?;
    let text = journal();

    let line = text
        .lines()
        .find(|l| l.contains(&control))
        .ok_or("control line not journaled")?;
    assert!(
        line.contains("red") && line.contains("bell"),
        "text kept: {line}"
    );
    assert!(
        line.chars().all(|c| !c.is_control() || c == '\t'),
        "control characters must not reach the journal: {line:?}"
    );
    for escaped in ["\\u{1b}", "\\x1b", "\\u{7}", "\\x07", "\\u{0}"] {
        assert!(
            !line.contains(escaped),
            "escaped control character {escaped} in {line}"
        );
    }

    let longest_run = text
        .lines()
        .filter(|l| l.contains(&long))
        .map(|l| l.split(|c| c != 'y').map(str::len).max().unwrap_or(0))
        .max()
        .unwrap_or(0);
    assert!(longest_run > 0, "the long line is journaled, truncated");
    assert!(
        longest_run <= 256,
        "the line must be bounded to max_log_line_bytes, run of {longest_run}"
    );
    sup.stop_all().await;
    Ok(())
}

// ------------------------------------------------------------------ stopping

// exigence: BRIEF-PROD-1
#[tokio::test]
async fn sup_stop_terminates_the_process_and_removes_the_socket() -> R {
    let env = Env::new()?;
    // Normal case: the adapter obeys SIGTERM.
    let polite = Pkg::new("p")?;
    // Stubborn case: the launcher ignores SIGTERM and keeps a child adapter plus a loop alive,
    // so only the forced termination of the whole process group ends them.
    let stubborn = Pkg::new("q")?.shell(
        "echo $$ >> '{PIDS}'\ntrap '' TERM\n'{MOCK}' --script '{SCRIPT}' &\necho $! >> '{CHILDREN}'\nwhile :; do sleep 0.1; done",
    );
    env.add(&polite)?;
    env.add(&stubborn)?;
    let sup = start(&env, config(&env)).await?;

    guard(sup.ensure_running(&polite.name)).await??;
    let pid = running_pid(&sup, &polite.name)?;
    assert!(env.socket(&polite.name).exists());
    guard(sup.stop(&polite.name)).await??;
    wait_until("process terminated", || (!pid_alive(pid)).then_some(())).await?;
    assert!(!env.socket(&polite.name).exists(), "socket removed");
    let r = report(&sup, &polite.name)?;
    assert_eq!(r.status, AdapterStatus::Stopped);
    assert!(r.pid.is_none());

    guard(sup.ensure_running(&stubborn.name)).await??;
    let leader = recorded_pids(&env.side(&stubborn.name, "pids"));
    let child = recorded_pids(&env.side(&stubborn.name, "children"));
    assert_eq!((leader.len(), child.len()), (1, 1));
    assert!(pid_alive(leader[0]) && pid_alive(child[0]));
    guard(sup.stop(&stubborn.name)).await??;
    wait_until("stubborn launcher killed", || {
        (!pid_alive(leader[0])).then_some(())
    })
    .await?;
    wait_until("its child killed too", || {
        (!pid_alive(child[0])).then_some(())
    })
    .await?;
    assert!(!env.socket(&stubborn.name).exists());
    assert_eq!(report(&sup, &stubborn.name)?.status, AdapterStatus::Stopped);
    Ok(())
}

// exigence: BRIEF-PROD-1
#[tokio::test]
async fn sup_adapter_dies_when_the_supervisor_is_dropped() -> R {
    let env = Env::new()?;
    // A launcher with a child, to check the whole process group goes away.
    let pkg = Pkg::new("w")?.shell(
        "echo $$ >> '{PIDS}'\n'{MOCK}' --script '{SCRIPT}' &\necho $! >> '{CHILDREN}'\nwait",
    );
    env.add(&pkg)?;
    let sup = start(&env, config(&env)).await?;
    guard(sup.ensure_running(&pkg.name)).await??;
    let leader = recorded_pids(&env.side(&pkg.name, "pids"));
    let child = recorded_pids(&env.side(&pkg.name, "children"));
    assert_eq!((leader.len(), child.len()), (1, 1));
    assert!(pid_alive(leader[0]) && pid_alive(child[0]));

    drop(sup);
    wait_until("supervised processes gone", || {
        (!pid_alive(leader[0]) && !pid_alive(child[0])).then_some(())
    })
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ devices, errors, versions

// exigence: NSO-DEVICE-NEDID-01
#[tokio::test]
async fn sup_one_process_serves_several_devices() -> R {
    let env = Env::new()?;
    let (a, b) = (
        format!("a{}", random_hex(3)?),
        format!("b{}", random_hex(3)?),
    );
    let pkg = Pkg::new("m")?.devices(&[&a, &b]).recorded();
    env.add(&pkg)?;
    let sup = start(&env, config(&env)).await?;

    let (first, second) = tokio::join!(
        guard(sup.ensure_running(&pkg.name)),
        guard(sup.ensure_running(&pkg.name))
    );
    let (first, second) = (first??, second??);
    guard(first.connect(&target(&a), &credentials()?)).await??;
    guard(second.connect(&target(&b), &credentials()?)).await??;
    guard(first.get_config(&a, &[])).await??;
    guard(second.get_config(&b, &[])).await??;
    assert_eq!(guard(first.ping()).await??.devices_connected, 2);
    assert_eq!(guard(second.ping()).await??.devices_connected, 2);

    let launched = recorded_pids(&env.side(&pkg.name, "pids"));
    assert_eq!(launched.len(), 1, "one process for the package");
    let reports: Vec<_> = sup
        .status()
        .into_iter()
        .filter(|r| r.name == pkg.name)
        .collect();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].pid, Some(launched[0]));
    sup.stop_all().await;
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn sup_pending_calls_fail_with_a_typed_error_when_the_process_dies() -> R {
    let env = Env::new()?;
    let device = format!("d{}", random_hex(3)?);
    // The process exits while `Commit` is in progress.
    let committing = Pkg::new("k")?
        .devices(&[&device])
        .chaos(json!({ "crash_on_call": "Commit" }));
    // The process is killed from outside while a `Ping` waits for an answer that never comes.
    let silent = Pkg::new("l")?.chaos(json!({ "ignore_ping": true }));
    env.add(&committing)?;
    env.add(&silent)?;
    let cfg = SupervisorConfig {
        rpc_deadlines: RpcDeadlines {
            ping: GUARD,
            ..RPC_DEADLINES
        },
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;

    let backend = guard(sup.ensure_running(&committing.name)).await??;
    guard(backend.connect(&target(&device), &credentials()?)).await??;
    let tx = format!("tx-{}", random_hex(4)?);
    let plan = guard(backend.prepare(&device, &tx, &[rename("x")], None, false)).await??;
    let e = err_of(guard(backend.commit(&device, &tx, &plan.token)).await?)?;
    assert!(
        matches!(&e, AdapterError::Unavailable { .. }),
        "expected Unavailable, got {e:?}"
    );
    assert_eq!(
        e.effect(),
        AdapterEffect::Uncertain,
        "a commit lost with the process leaves the device state uncertain"
    );

    let backend = guard(sup.ensure_running(&silent.name)).await??;
    let pid = running_pid(&sup, &silent.name)?;
    let pending = tokio::spawn({
        let backend = backend.clone();
        async move { backend.ping().await }
    });
    // Settle: let the `Ping` reach the adapter before the kill (the call fails either way).
    tokio::time::sleep(Duration::from_millis(100)).await;
    kill9(pid);
    let outcome = guard(pending).await??;
    let e = err_of(outcome)?;
    assert!(
        matches!(&e, AdapterError::Unavailable { .. }),
        "expected Unavailable, got {e:?}"
    );
    Ok(())
}

// exigence: NSO-DEVICE-NEDID-01
#[tokio::test]
async fn sup_protocol_version_mismatch_prevents_running() -> R {
    let env = Env::new()?;
    let pkg = Pkg::new("v")?.chaos(json!({ "protocol_version": 2 }));
    env.add(&pkg)?;
    let sup = start(&env, config(&env)).await?;

    let e = err_of(guard(sup.ensure_running(&pkg.name)).await?)?;
    assert!(
        matches!(
            e,
            AdapterError::StartFailed { .. } | AdapterError::ProtocolVersion { .. }
        ),
        "unexpected error: {e:?}"
    );
    let mut ever_running = false;
    let failed = wait_until("failed status", || {
        let r = report(&sup, &pkg.name).ok()?;
        ever_running |= r.status == AdapterStatus::Running;
        (r.status == AdapterStatus::Failed).then_some(r)
    })
    .await?;
    assert!(
        !ever_running,
        "an adapter speaking another protocol is never Running"
    );
    let reason = failed.last_error.ok_or("Failed must carry the reason")?;
    let lower = reason.to_lowercase();
    assert!(
        lower.contains("protocol") || lower.contains("version"),
        "the reason must name the protocol version: {reason}"
    );
    Ok(())
}

// exigence: NSO-DEVICE-NEDID-04
#[tokio::test]
async fn sup_builtin_package_needs_no_process() -> R {
    let env = Env::new()?;
    let pkg = Pkg::builtin("b")?;
    env.add(&pkg)?;
    let sup = start(&env, config(&env)).await?;

    let backend = guard(sup.ensure_running(&pkg.name)).await??;
    let caps = guard(backend.describe()).await??;
    assert_eq!(caps.protocol_version, 1);
    let r = report(&sup, &pkg.name)?;
    assert_eq!(r.status, AdapterStatus::Running);
    assert!(r.pid.is_none(), "a built-in adapter has no process");
    assert_eq!(r.restarts, 0);
    assert!(!env.socket(&pkg.name).exists(), "and no socket");
    sup.stop_all().await;
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn sup_memory_limit_below_the_minimum_is_refused() -> R {
    let env = Env::new()?;
    let pkg = Pkg::new("r")?.recorded();
    env.add(&pkg)?;

    // Below the minimum (512 MiB): the adapter is not launched.
    let cfg = SupervisorConfig {
        memory_limit_mib: Some(256),
        ..config(&env)
    };
    match guard(AdapterSupervisor::start(env.catalog()?, cfg)).await? {
        Err(_) => {}
        Ok(sup) => {
            let e = err_of(guard(sup.ensure_running(&pkg.name)).await?)?;
            assert!(matches!(e, AdapterError::StartFailed { .. }), "got {e:?}");
        }
    }
    assert!(
        recorded_pids(&env.side(&pkg.name, "pids")).is_empty(),
        "no process may be launched with an invalid limit"
    );

    // A valid limit works.
    let cfg = SupervisorConfig {
        memory_limit_mib: Some(4096),
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;
    guard(sup.ensure_running(&pkg.name)).await??;
    assert_eq!(report(&sup, &pkg.name)?.status, AdapterStatus::Running);
    sup.stop_all().await;
    Ok(())
}

// exigence: NSO-DEVICE-NEDID-02
#[tokio::test]
async fn sup_status_report_lists_every_adapter_with_pid_and_restarts() -> R {
    let env = Env::new()?;
    let device = format!("d{}", random_hex(3)?);
    let builtin = Pkg::builtin("a")?.version("2.0.0");
    let process = Pkg::new("b")?.version("1.2.3").devices(&[&device]);
    env.add(&builtin)?;
    env.add(&process)?;
    let cfg = SupervisorConfig {
        health_interval: Duration::from_millis(50),
        ..config(&env)
    };
    let sup = start(&env, cfg).await?;

    // Every registered adapter is listed, sorted by name, before any launch.
    let names: Vec<String> = sup.status().into_iter().map(|r| r.name).collect();
    assert_eq!(names, vec![builtin.name.clone(), process.name.clone()]);

    guard(sup.ensure_running(&builtin.name)).await??;
    let backend = guard(sup.ensure_running(&process.name)).await??;
    guard(backend.connect(&target(&device), &credentials()?)).await??;
    // The count comes from the periodic `Ping`.
    wait_until("one device reported by the health check", || {
        (report(&sup, &process.name).ok()?.devices_connected == 1).then_some(())
    })
    .await?;

    let reports = sup.status();
    assert_eq!(reports.len(), 2);
    let (a, b) = (&reports[0], &reports[1]);
    assert_eq!(
        (a.name.as_str(), a.version.as_str()),
        (builtin.name.as_str(), "2.0.0")
    );
    assert_eq!(
        (b.name.as_str(), b.version.as_str()),
        (process.name.as_str(), "1.2.3")
    );
    assert_eq!(
        (a.status, b.status),
        (AdapterStatus::Running, AdapterStatus::Running)
    );
    assert!(a.pid.is_none());
    assert!(b.pid.is_some_and(pid_alive));
    assert_eq!((a.restarts, b.restarts), (0, 0));
    assert_eq!(b.devices_connected, 1);
    assert!(b.last_error.is_none());
    assert_eq!(b.dropped_log_lines, 0);
    sup.stop_all().await;
    Ok(())
}
