//! Built-in declarative CLI adapter (`runtime.type: builtin`, `kind: cli`).
//!
//! The adapter drives a device in CLI, over SSH (interactive shell) or Telnet, through
//! [`GenericCliPlugin`] and a [`SupervisedCliSession`]. The device is described by a YAML
//! declaration (`CliDeclaration`) and a YANG model; both are read from the paths of the profile
//! settings:
//!
//! - `declaration_file`: path of the YAML declaration;
//! - `yang_dir`: directory holding the `.yang` modules of the model;
//! - `transport`: `ssh` (default) or `telnet`; `allow_telnet` must be `true` for Telnet;
//! - `actions` (optional): `{"/module:name": {command, inputs: {name: regex}, output: regex}}`.
//!
//! Secrets: the user name of the credentials, `password` and the optional secondary
//! `enable_password`. No secret is logged or put in an error, a plan or a `Debug` output.
//!
//! One session per device is kept between calls; it is dropped after any error, so that the next
//! call opens a clean one. A write goes through `apply_with_return`: the lines of the displayed
//! plan are the only lines sent, and a failure is rolled back with the lines actually sent.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::generic_cli_plugin::{GenericCliPlugin, is_entry, overlay};
use nos_connect::netconf_transport::Secret;
use nos_connect::plugin_cli::{
    CliPluginCapabilities, CliSessionRules, ModuleYang, PlanCli, PluginCli, RollbackCapabilities,
    SessionCli, SupervisedCliSession, TransportCli, apply_with_return, build_cli_plan,
    clean_output, mask_line, read_isolated_config,
};
use nos_connect::telnet_transport::{TelnetConfig, TelnetTransport};
use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json, encoder_json,
};
use nos_data::diff::{Difference, diff};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::validation::Scope;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use nos_yang::schema::NodeKind;
use russh::ChannelMsg;
use russh::client::{self, Handler};
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc as tokio_mpsc;

use crate::backend::{
    AdapterBackend, BackendFuture, Capabilities, Change, ChangeOp, CommitOutcome, ConnectionTarget,
    FingerprintKind, FingerprintValue, NativeStep, NotificationStream, PingOutcome, PreparedPlan,
    RollbackStrategy,
};
use crate::credentials::Credentials;
use crate::errors::{AdapterEffect, AdapterError};

const PACKAGE: &str = "cli";
const MAX_CHANGES: u32 = 1_000;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_MODEL_FILES: usize = 256;
const MAX_KEPT: usize = 1_024;
const MAX_ARGUMENT_CHARS: usize = 256;
const MAX_LINE_CHARS: usize = 1_024;
const MAX_MESSAGE_CHARS: usize = 300;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_READ_CHUNK_BYTES: usize = 64 * 1024;
const MAX_LOGIN_BYTES: usize = 64 * 1024;
const TAIL_SCAN_WINDOW_BYTES: usize = 1024;

// ------------------------------------------------------------------ small helpers

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn invalid_setting(field: &str, reason: &str) -> AdapterError {
    AdapterError::InvalidSettings {
        package: PACKAGE.to_owned(),
        field: field.to_owned(),
        reason: reason.to_owned(),
    }
}

fn validation(device: &str, message: &str) -> AdapterError {
    AdapterError::Validation {
        device: device.to_owned(),
        message: message.to_owned(),
    }
}

fn internal(message: &str, effect: AdapterEffect) -> AdapterError {
    AdapterError::Internal {
        message: message.to_owned(),
        effect,
    }
}

/// Text safe to put in an error: the known secrets are replaced, control characters dropped and
/// the length bounded.
fn safe_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_owned();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        out = out.replace(secret.as_str(), "***");
    }
    out.chars()
        .filter(|c| !c.is_control())
        .take(MAX_MESSAGE_CHARS)
        .collect()
}

fn control_free(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}')
}

// ------------------------------------------------------------------ regular expressions

/// Bounded wrapper around the `regex` crate for the argument and output patterns of actions.
///
/// The engine runs in time linear in the text (no backtracking) and refuses back references and
/// look-around. The pattern length, the compiled size, the nesting depth and the text length are
/// bounded here, because the patterns come from declarations and the texts from devices: a text
/// that is too long never matches.
mod rx {
    const MAX_PATTERN: usize = 512;
    const MAX_INPUT: usize = 1024;
    const MAX_COMPILED_BYTES: usize = 1 << 20;
    const MAX_NEST: u32 = 16;

    /// Refuses a quantifier applied to a quantifier (`a**`, `a+*`); a single `?` after a
    /// quantifier (lazy form) is allowed.
    fn stacked_quantifier(pattern: &str) -> bool {
        let (mut escaped, mut in_class, mut state) = (false, false, 0u8);
        for c in pattern.chars() {
            if escaped {
                escaped = false;
                state = 0;
                continue;
            }
            match c {
                '\\' => {
                    escaped = true;
                    state = 0;
                }
                '[' if !in_class => in_class = true,
                ']' if in_class => in_class = false,
                '*' | '+' | '?' if !in_class => {
                    state = match (state, c) {
                        (0, _) => 1,
                        (1, '?') => 2,
                        _ => return true,
                    };
                }
                _ => state = 0,
            }
        }
        false
    }

    /// A compiled expression.
    #[derive(Debug, Clone)]
    pub struct Regex {
        inner: regex::Regex,
    }

    impl Regex {
        /// Compiles `pattern`.
        pub fn new(pattern: &str) -> Result<Regex, String> {
            if pattern.chars().count() > MAX_PATTERN {
                return Err("expression too long".to_owned());
            }
            if stacked_quantifier(pattern) {
                return Err("repetition applied to a repetition".to_owned());
            }
            regex::RegexBuilder::new(pattern)
                .size_limit(MAX_COMPILED_BYTES)
                .dfa_size_limit(MAX_COMPILED_BYTES)
                .nest_limit(MAX_NEST)
                .build()
                .map(|inner| Regex { inner })
                .map_err(|error| error.to_string())
        }

        /// Compiles `pattern` so that it has to match the whole text.
        pub fn whole(pattern: &str) -> Result<Regex, String> {
            Regex::new(&format!("^(?:{pattern})$"))
        }

        /// Searches `text`; returns the named groups that took part in the match.
        pub fn captures(&self, text: &str) -> Option<Vec<(String, String)>> {
            if text.chars().take(MAX_INPUT + 1).count() > MAX_INPUT {
                return None;
            }
            let found = self.inner.captures(text)?;
            Some(
                self.inner
                    .capture_names()
                    .flatten()
                    .filter_map(|name| {
                        let value = found.name(name)?;
                        Some((name.to_owned(), value.as_str().to_owned()))
                    })
                    .collect(),
            )
        }

        /// `true` when the expression matches somewhere in `text`.
        pub fn is_match(&self, text: &str) -> bool {
            self.captures(text).is_some()
        }
    }
}

// ------------------------------------------------------------------ settings

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    Ssh,
    Telnet,
}

#[derive(Debug)]
enum Piece {
    Text(String),
    Argument(String),
}

#[derive(Debug)]
struct ActionSpec {
    module: String,
    template: Vec<Piece>,
    inputs: Vec<(String, rx::Regex)>,
    output: Option<rx::Regex>,
}

#[derive(Debug)]
struct Settings {
    declaration_file: PathBuf,
    yang_dir: PathBuf,
    wire: Wire,
    allow_telnet: bool,
    actions: BTreeMap<String, ActionSpec>,
}

fn text_field(map: &Map<String, Value>, key: &str) -> Result<Option<String>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(_) => Err(invalid_setting(key, "expected a non-empty text")),
    }
}

fn absolute_path(map: &Map<String, Value>, key: &str) -> Result<PathBuf, AdapterError> {
    let text = text_field(map, key)?.ok_or_else(|| invalid_setting(key, "missing"))?;
    let path = PathBuf::from(text);
    if !path.is_absolute() {
        return Err(invalid_setting(key, "an absolute path is required"));
    }
    Ok(path)
}

fn parse_template(text: &str, inputs: &[(String, rx::Regex)]) -> Result<Vec<Piece>, String> {
    let mut pieces = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                current.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                current.push('}');
            }
            '{' => {
                let mut name = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(c) => name.push(c),
                        None => return Err("unclosed placeholder".to_owned()),
                    }
                }
                if !inputs.iter().any(|(n, _)| *n == name) {
                    return Err("placeholder without input".to_owned());
                }
                if !current.is_empty() {
                    pieces.push(Piece::Text(std::mem::take(&mut current)));
                }
                pieces.push(Piece::Argument(name));
            }
            '}' => return Err("unbalanced brace".to_owned()),
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        pieces.push(Piece::Text(current));
    }
    Ok(pieces)
}

fn parse_actions(value: &Value) -> Result<BTreeMap<String, ActionSpec>, AdapterError> {
    let field = "actions";
    let Value::Object(map) = value else {
        return Err(invalid_setting(field, "expected an object"));
    };
    let mut actions = BTreeMap::new();
    for (path, spec) in map {
        let name = path.trim_start_matches('/');
        let module = name.split_once(':').map(|(m, _)| m).unwrap_or("");
        if name.is_empty() || name.contains('/') || name.contains('[') {
            return Err(invalid_setting(
                field,
                "only `/module:name` actions are supported",
            ));
        }
        let Value::Object(spec) = spec else {
            return Err(invalid_setting(field, "an action must be an object"));
        };
        let mut inputs = Vec::new();
        if let Some(Value::Object(declared)) = spec.get("inputs") {
            for (input, pattern) in declared {
                let Value::String(pattern) = pattern else {
                    return Err(invalid_setting(field, "an input pattern must be a text"));
                };
                let regex = rx::Regex::whole(pattern)
                    .map_err(|_| invalid_setting(field, "an input pattern is not valid"))?;
                inputs.push((input.clone(), regex));
            }
        } else if spec.get("inputs").is_some() {
            return Err(invalid_setting(field, "`inputs` must be an object"));
        }
        let command = match spec.get("command") {
            Some(Value::String(command)) if !command.is_empty() => command,
            _ => return Err(invalid_setting(field, "an action needs a `command`")),
        };
        let template = parse_template(command, &inputs)
            .map_err(|_| invalid_setting(field, "the command template is not valid"))?;
        let output = match spec.get("output") {
            None | Some(Value::Null) => None,
            Some(Value::String(pattern)) => Some(
                rx::Regex::new(pattern)
                    .map_err(|_| invalid_setting(field, "the output pattern is not valid"))?,
            ),
            Some(_) => return Err(invalid_setting(field, "`output` must be a text")),
        };
        actions.insert(
            path.clone(),
            ActionSpec {
                module: module.to_owned(),
                template,
                inputs,
                output,
            },
        );
    }
    Ok(actions)
}

fn parse_settings(target: &ConnectionTarget) -> Result<Settings, AdapterError> {
    if target.settings_json.len() > 1024 * 1024 {
        return Err(invalid_setting("settings", "too big"));
    }
    let value: Value = serde_json::from_str(&target.settings_json)
        .map_err(|_| invalid_setting("settings", "not valid JSON"))?;
    let Value::Object(map) = value else {
        return Err(invalid_setting("settings", "expected an object"));
    };
    let wire = match text_field(&map, "transport")?.as_deref() {
        None | Some("ssh") => Wire::Ssh,
        Some("telnet") => Wire::Telnet,
        Some(_) => return Err(invalid_setting("transport", "expected `ssh` or `telnet`")),
    };
    let allow_telnet = match map.get("allow_telnet") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(invalid_setting("allow_telnet", "expected a boolean")),
    };
    if wire == Wire::Telnet && !allow_telnet {
        return Err(invalid_setting(
            "allow_telnet",
            "cleartext Telnet needs `allow_telnet: true`",
        ));
    }
    let actions = match map.get("actions") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(value) => parse_actions(value)?,
    };
    Ok(Settings {
        declaration_file: absolute_path(&map, "declaration_file")?,
        yang_dir: absolute_path(&map, "yang_dir")?,
        wire,
        allow_telnet,
        actions,
    })
}

fn settings_schema() -> String {
    json!({
        "type": "object",
        "required": ["declaration_file", "yang_dir"],
        "properties": {
            "declaration_file": { "type": "string" },
            "yang_dir": { "type": "string" },
            "transport": { "type": "string", "enum": ["ssh", "telnet"] },
            "allow_telnet": { "type": "boolean" },
            "actions": { "type": "object" }
        }
    })
    .to_string()
}

fn secret_text(credentials: &Credentials, key: &str) -> Option<String> {
    let secret = credentials.secrets().get(key)?;
    let text = String::from_utf8(secret.as_bytes().to_vec()).ok()?;
    if text.is_empty() { None } else { Some(text) }
}

async fn read_text(path: &std::path::Path, field: &str) -> Result<String, AdapterError> {
    let size = tokio::fs::metadata(path)
        .await
        .map_err(|_| invalid_setting(field, "the file cannot be read"))?
        .len();
    if size > MAX_FILE_BYTES {
        return Err(invalid_setting(field, "the file is too big"));
    }
    tokio::fs::read_to_string(path)
        .await
        .map_err(|_| invalid_setting(field, "the file cannot be read"))
}

/// Reads the `.yang` files of `dir` (sorted by name) and compiles them.
async fn load_model(
    dir: &std::path::Path,
) -> Result<(Arc<YangContext>, Vec<ModuleYang>), AdapterError> {
    let field = "yang_dir";
    let mut entries = tokio::fs::read_dir(dir)
        .await
        .map_err(|_| invalid_setting(field, "the directory cannot be read"))?;
    let mut files = Vec::new();
    while let Some(entry) = entries
        .next_entry()
        .await
        .map_err(|_| invalid_setting(field, "the directory cannot be read"))?
    {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("yang") && path.is_file() {
            files.push(path);
        }
        if files.len() > MAX_MODEL_FILES {
            return Err(invalid_setting(field, "too many model files"));
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(invalid_setting(field, "no .yang file found"));
    }
    let mut builder = ContextBuilder::new();
    let mut modules = Vec::new();
    for file in files {
        let text = read_text(&file, field).await?;
        builder = builder
            .add_module_text(&text, FormatSource::Yang)
            .map_err(|_| invalid_setting(field, "a model file is not valid"))?;
        let name = file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module")
            .to_owned();
        modules.push(ModuleYang {
            name,
            revision: None,
            text,
        });
    }
    let context = builder
        .compile()
        .map_err(|_| invalid_setting(field, "the model cannot be compiled"))?;
    Ok((Arc::new(context), modules))
}

// ------------------------------------------------------------------ connection

/// Everything needed to open a session. The secrets stay in memory only.
struct Link {
    device: String,
    host: String,
    port: u16,
    wire: Wire,
    allow_telnet: bool,
    user: String,
    password: Secret,
    enable: Option<Secret>,
    fingerprint: Option<String>,
}

/// SSH transport bridged to the blocking session: a task owns the channel.
struct SshTransport {
    incoming: std::sync::mpsc::Receiver<Vec<u8>>,
    outgoing: tokio_mpsc::UnboundedSender<Vec<u8>>,
}

impl TransportCli for SshTransport {
    fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
        self.outgoing
            .send(bytes.to_vec())
            .map_err(|_| ConnectionError::ClosedSession)
    }

    fn read(&mut self, timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
        match self.incoming.recv_timeout(timeout) {
            Ok(mut bytes) => {
                while bytes.len() < MAX_READ_CHUNK_BYTES {
                    let Ok(more) = self.incoming.try_recv() else {
                        break;
                    };
                    bytes.extend(more);
                }
                Ok(bytes)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err(ConnectionError::TimeoutExceeded {
                    operation: "read".to_owned(),
                    duration: timeout,
                })
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(ConnectionError::ClosedSession)
            }
        }
    }
}

/// Host key check: the key must have exactly the fingerprint of the profile.
struct HostCheck {
    expected: String,
    refused: Arc<AtomicBool>,
}

impl Handler for HostCheck {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let accepted = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string() == self.expected
            }
            _ => false,
        };
        if !accepted {
            self.refused.store(true, Ordering::SeqCst);
        }
        Ok(accepted)
    }
}

fn unreachable_error(device: &str, reason: &str) -> AdapterError {
    AdapterError::Unreachable {
        device: device.to_owned(),
        reason: reason.to_owned(),
    }
}

fn auth_failed(device: &str, reason: &str) -> AdapterError {
    AdapterError::AuthFailed {
        device: device.to_owned(),
        reason: reason.to_owned(),
    }
}

async fn ssh_steps(link: &Link, expected: String) -> Result<SshTransport, AdapterError> {
    let device = link.device.as_str();
    let socket = tokio::net::TcpStream::connect((link.host.as_str(), link.port))
        .await
        .map_err(|_| unreachable_error(device, "the TCP connection failed"))?;
    if socket.set_nodelay(true).is_err() {
        tracing::debug!(device = %device, "TCP_NODELAY not applied");
    }
    let refused = Arc::new(AtomicBool::new(false));
    let handler = HostCheck {
        expected,
        refused: Arc::clone(&refused),
    };
    let config = Arc::new(client::Config::default());
    let mut session = match client::connect_stream(config, socket, handler).await {
        Ok(session) => session,
        Err(_) if refused.load(Ordering::SeqCst) => {
            return Err(auth_failed(
                device,
                "the host key does not match the profile",
            ));
        }
        Err(_) => return Err(unreachable_error(device, "the SSH handshake failed")),
    };
    let authenticated = session
        .authenticate_password(link.user.clone(), link.password.expose().to_owned())
        .await
        .map_err(|_| unreachable_error(device, "the SSH authentication could not be run"))?;
    if !authenticated.success() {
        return Err(auth_failed(device, "authentication denied"));
    }
    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|_| unreachable_error(device, "the SSH channel could not be opened"))?;
    channel
        .request_pty(true, "vt100", 200, 50, 0, 0, &[])
        .await
        .map_err(|_| unreachable_error(device, "the terminal request failed"))?;
    channel
        .request_shell(true)
        .await
        .map_err(|_| unreachable_error(device, "the shell request failed"))?;
    let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (out_tx, mut out_rx) = tokio_mpsc::unbounded_channel::<Vec<u8>>();
    let mut accepted = 0;
    while accepted < 2 {
        match channel.wait().await {
            Some(ChannelMsg::Success) => accepted += 1,
            Some(ChannelMsg::Failure) => {
                return Err(unreachable_error(device, "the shell was refused"));
            }
            Some(ChannelMsg::Data { data }) => {
                let _ = in_tx.send(data.to_vec());
            }
            Some(_) => {}
            None => return Err(unreachable_error(device, "the channel closed too early")),
        }
    }
    tokio::spawn(async move {
        loop {
            tokio::select! {
                message = channel.wait() => match message {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        if in_tx.send(data.to_vec()).is_err() {
                            break;
                        }
                    }
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                    Some(_) => {}
                },
                outgoing = out_rx.recv() => match outgoing {
                    Some(bytes) => {
                        if channel.data(&bytes[..]).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
        let _ = channel.close().await;
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "closing", "en")
            .await;
    });
    Ok(SshTransport {
        incoming: in_rx,
        outgoing: out_tx,
    })
}

async fn open_ssh(link: &Link) -> Result<SshTransport, AdapterError> {
    let Some(expected) = link.fingerprint.clone() else {
        return Err(invalid_setting(
            "host_fingerprint",
            "the SSH host key fingerprint is required",
        ));
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, ssh_steps(link, expected)).await {
        Ok(result) => result,
        Err(_) => Err(AdapterError::Timeout {
            operation: "connect".to_owned(),
            duration: CONNECT_TIMEOUT,
            effect: AdapterEffect::Unchanged,
        }),
    }
}

fn open_telnet(link: &Link) -> Result<TelnetTransport, AdapterError> {
    let config = TelnetConfig {
        host: link.host.clone(),
        port: link.port,
        allow_telnet: link.allow_telnet,
        username: Some(link.user.clone()),
        password: Some(link.password.clone()),
        connect_timeout: CONNECT_TIMEOUT,
    };
    TelnetTransport::connect(config).map_err(|error| match error {
        ConnectionError::AuthenticationDenied { .. } => {
            auth_failed(&link.device, "authentication denied")
        }
        ConnectionError::TimeoutExceeded { .. } => AdapterError::Timeout {
            operation: "connect".to_owned(),
            duration: CONNECT_TIMEOUT,
            effect: AdapterEffect::Unchanged,
        },
        ConnectionError::UnsupportedTransport { .. } => {
            invalid_setting("allow_telnet", "cleartext Telnet is not allowed")
        }
        _ => unreachable_error(&link.device, "the Telnet connection failed"),
    })
}

fn tail_slice_for_prompt(raw: &[u8]) -> &[u8] {
    let after_newline = raw.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let mut start = after_newline.max(raw.len().saturating_sub(TAIL_SCAN_WINDOW_BYTES));
    while start < raw.len() && (raw[start] & 0xC0) == 0x80 {
        start += 1;
    }
    &raw[start..]
}

/// Reads from `transport` until the last line of the text satisfies `done`. Returns the cleaned
/// text.
///
/// Enforces a strict `MAX_LOGIN_BYTES` memory ceiling on `raw` and scans only a bounded tail
/// window per chunk (`O(1)` per read instead of `O(N^2)`), cleaning the full buffer once when
/// `done` matches.
fn read_until(
    transport: &mut dyn TransportCli,
    deadline: Instant,
    device: &str,
    done: &dyn Fn(&str) -> bool,
) -> Result<String, AdapterError> {
    let mut raw: Vec<u8> = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AdapterError::Timeout {
                operation: "login".to_owned(),
                duration: CONNECT_TIMEOUT,
                effect: AdapterEffect::Unchanged,
            });
        }
        match transport.read(remaining) {
            Ok(bytes) => {
                if bytes.is_empty() {
                    return Err(unreachable_error(device, "the session closed during login"));
                }
                let next_len = raw.len().saturating_add(bytes.len());
                if next_len > MAX_LOGIN_BYTES {
                    return Err(AdapterError::LimitExceeded {
                        limit: "CLI login banner bytes".to_owned(),
                        value: next_len,
                        maximum: MAX_LOGIN_BYTES,
                    });
                }
                raw.extend(bytes);
            }
            Err(ConnectionError::TimeoutExceeded { .. }) => continue,
            Err(_) => return Err(unreachable_error(device, "the session closed during login")),
        }
        let window_text = clean_output(tail_slice_for_prompt(&raw));
        let window_tail = window_text.rsplit('\n').next().unwrap_or("").trim_end();
        if done(window_tail) {
            let full = clean_output(&raw);
            let full_tail = full.rsplit('\n').next().unwrap_or("").trim_end();
            if done(full_tail) {
                return Ok(full);
            }
        }
    }
}

fn ends_with_prompt(tail: &str) -> bool {
    tail.ends_with('#') || tail.ends_with('>') || tail.ends_with('$')
}

/// Leaves the user mode: `enable`, answering the secondary password when it is asked.
fn elevate(transport: &mut dyn TransportCli, link: &Link) -> Result<(), AdapterError> {
    let device = link.device.as_str();
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    if link.wire == Wire::Ssh {
        read_until(transport, deadline, device, &ends_with_prompt)?;
    }
    transport
        .write(b"enable\n")
        .map_err(|_| unreachable_error(device, "the session closed during login"))?;
    let asked =
        |tail: &str| tail.to_ascii_lowercase().ends_with("password:") || ends_with_prompt(tail);
    let text = read_until(transport, deadline, device, &asked)?;
    let tail = text.rsplit('\n').next().unwrap_or("").trim_end();
    let mut privileged = tail.ends_with('#');
    if tail.to_ascii_lowercase().ends_with("password:") {
        let Some(secret) = &link.enable else {
            return Err(auth_failed(device, "the secondary password is required"));
        };
        transport
            .write(format!("{}\n", secret.expose()).as_bytes())
            .map_err(|_| unreachable_error(device, "the session closed during login"))?;
        let text = read_until(transport, deadline, device, &ends_with_prompt)?;
        privileged = text
            .rsplit('\n')
            .next()
            .unwrap_or("")
            .trim_end()
            .ends_with('#');
    }
    if privileged {
        Ok(())
    } else {
        Err(auth_failed(device, "the secondary password was refused"))
    }
}

async fn open_session(
    link: &Arc<Link>,
    rules: &CliSessionRules,
) -> Result<SupervisedCliSession, AdapterError> {
    let transport: Box<dyn TransportCli> = match link.wire {
        Wire::Ssh => Box::new(open_ssh(link).await?),
        Wire::Telnet => {
            let link = Arc::clone(link);
            let transport = tokio::task::spawn_blocking(move || open_telnet(&link))
                .await
                .map_err(|_| internal("the Telnet task failed", AdapterEffect::Unchanged))??;
            Box::new(transport)
        }
    };
    let link = Arc::clone(link);
    let rules = rules.clone();
    tokio::task::spawn_blocking(move || {
        let mut transport = transport;
        elevate(&mut *transport, &link)?;
        Ok(SupervisedCliSession::new_value(transport, rules))
    })
    .await
    .map_err(|_| internal("the login task failed", AdapterEffect::Unchanged))?
}

// ------------------------------------------------------------------ errors

/// Converts a core error into an adapter error. `writing` tells that lines may have reached the
/// device, so that a lost answer leaves the effect uncertain.
fn map_error(
    device: &str,
    error: ConnectionError,
    writing: bool,
    secrets: &[String],
) -> AdapterError {
    let effect = if writing {
        AdapterEffect::Uncertain
    } else {
        AdapterEffect::Unchanged
    };
    match error {
        ConnectionError::CliApplicationCancelled { cause, .. } => AdapterError::RejectedByDevice {
            device: device.to_owned(),
            message: safe_text(&cause.to_string(), secrets),
            effect: AdapterEffect::Unchanged,
        },
        ConnectionError::DeviceDesynchronized { reason, .. } => AdapterError::Unavailable {
            reason: safe_text(&reason, secrets),
            effect: AdapterEffect::Uncertain,
        },
        ConnectionError::CliCommandRefused { .. } => AdapterError::RejectedByDevice {
            device: device.to_owned(),
            message: safe_text(&error.to_string(), secrets),
            effect,
        },
        ConnectionError::TimeoutExceeded {
            operation,
            duration,
        } => AdapterError::Timeout {
            operation: safe_text(&operation, secrets),
            duration,
            effect,
        },
        ConnectionError::AuthenticationDenied { .. } | ConnectionError::HostKeyRefused { .. } => {
            auth_failed(device, "authentication denied")
        }
        ConnectionError::ClosedSession
        | ConnectionError::Network { .. }
        | ConnectionError::Ssh { .. } => unreachable_error(device, "the session closed"),
        ConnectionError::PluginCliError { message, .. } => {
            validation(device, &safe_text(&message, secrets))
        }
        ConnectionError::DeniedOperation { .. } => {
            validation(device, "the line was refused before it was sent")
        }
        ConnectionError::Data(_) => AdapterError::InvalidData {
            reason: "the data read from the device does not fit the model".to_owned(),
        },
        other => AdapterError::Internal {
            message: safe_text(&other.to_string(), secrets),
            effect,
        },
    }
}

// ------------------------------------------------------------------ device state

struct Prepared {
    seq: u64,
    token: String,
    diff: Difference,
}

struct RevertRecord {
    seq: u64,
    lines: Option<Vec<String>>,
    in_progress: bool,
    done: bool,
}

#[derive(Default)]
struct Book {
    counter: u64,
    prepared: HashMap<String, Prepared>,
    reverts: HashMap<String, RevertRecord>,
    tx_reverts: HashMap<String, String>,
}

impl Book {
    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }
}

fn evict<V>(map: &mut HashMap<String, V>, seq_of: impl Fn(&V) -> u64) {
    while map.len() >= MAX_KEPT {
        let oldest = map
            .iter()
            .min_by_key(|(_, v)| seq_of(v))
            .map(|(k, _)| k.clone());
        match oldest {
            Some(key) => {
                map.remove(&key);
            }
            None => break,
        }
    }
}

struct Device {
    name: String,
    plugin: Arc<GenericCliPlugin>,
    context: Arc<YangContext>,
    link: Arc<Link>,
    rules: CliSessionRules,
    capabilities: CliPluginCapabilities,
    secrets: Vec<String>,
    actions: BTreeMap<String, ActionSpec>,
    slot: tokio::sync::Mutex<Option<SupervisedCliSession>>,
    revert_lock: tokio::sync::Mutex<()>,
    book: Mutex<Book>,
}

impl Device {
    fn map(&self, error: ConnectionError, writing: bool) -> AdapterError {
        map_error(&self.name, error, writing, &self.secrets)
    }

    /// Runs `work` on a session of the device: the cached one when it is still alive, otherwise a
    /// new one. The session is kept only if it is still usable afterwards.
    async fn run<T, F>(&self, writing: bool, work: F) -> Result<T, AdapterError>
    where
        T: Send + 'static,
        F: FnOnce(&mut SupervisedCliSession) -> Result<T, ConnectionError> + Send + 'static,
    {
        let mut slot = self.slot.lock().await;
        let mut session = None;
        if let Some(cached) = slot.take()
            && cached.is_usable()
        {
            let (cached, alive) = tokio::task::spawn_blocking(move || {
                let mut cached = cached;
                let alive = cached.resynchronize().is_ok();
                (cached, alive)
            })
            .await
            .map_err(|_| internal("the CLI task failed", AdapterEffect::Unchanged))?;
            if alive {
                session = Some(cached);
            }
        }
        let mut session = match session {
            Some(session) => session,
            None => open_session(&self.link, &self.rules)
                .await
                .map_err(|e| self.scrub(e))?,
        };
        let (session, result) = tokio::task::spawn_blocking(move || {
            let result = work(&mut session);
            (session, result)
        })
        .await
        .map_err(|_| internal("the CLI task failed", AdapterEffect::Uncertain))?;
        if session.is_usable() {
            *slot = Some(session);
        }
        result.map_err(|e| self.map(e, writing))
    }

    fn scrub(&self, error: AdapterError) -> AdapterError {
        match error {
            AdapterError::Internal { message, effect } => AdapterError::Internal {
                message: safe_text(&message, &self.secrets),
                effect,
            },
            other => other,
        }
    }
}

// ------------------------------------------------------------------ changes and plans

fn data_error(device: &str, what: &str) -> AdapterError {
    validation(device, what)
}

/// Applies one change to `tree`.
fn apply_change(
    device: &str,
    context: &Arc<YangContext>,
    tree: &mut DataTree,
    change: &Change,
) -> Result<(), AdapterError> {
    let parsed = DataPath::parse(&change.path)
        .map_err(|_| data_error(device, "a change path is not valid"))?;
    let (path, kind, module, name) = {
        let (path, node) = parsed
            .resolve(context)
            .map_err(|_| data_error(device, "a change path is not in the model"))?;
        (
            path,
            node.kind(),
            node.module().to_owned(),
            node.name().to_owned(),
        )
    };
    let existing = tree.obtain(&path).is_some();
    match change.op {
        ChangeOp::Delete => {
            if !existing {
                return Err(data_error(device, "a deleted node does not exist"));
            }
            tree.delete(&path)
                .map_err(|_| data_error(device, "a node cannot be deleted"))?;
        }
        ChangeOp::Remove => {
            tree.delete(&path)
                .map_err(|_| data_error(device, "a node cannot be removed"))?;
        }
        ChangeOp::Create | ChangeOp::Merge | ChangeOp::Replace => {
            if change.op == ChangeOp::Create && existing {
                return Err(data_error(device, "a created node already exists"));
            }
            if change.op == ChangeOp::Replace
                && existing
                && !matches!(kind, NodeKind::Leaf | NodeKind::LeavesList)
            {
                tree.delete(&path)
                    .map_err(|_| data_error(device, "a node cannot be replaced"))?;
            }
            let value: Value = serde_json::from_str(&change.value_json)
                .map_err(|_| data_error(device, "a change value is not valid JSON"))?;
            let member = if is_entry(&path) {
                json!([value])
            } else {
                value
            };
            let mut body = Map::new();
            body.insert(format!("{module}:{name}"), member);
            let text = Value::Object(body).to_string();
            let part = decoder_json(
                context,
                text.as_bytes(),
                &JsonDecodingContext::Resource(path),
                &JsonDecodingOptions::default(),
            )
            .map_err(|_| data_error(device, "a change value does not fit the model"))?;
            overlay(tree, &part)
                .map_err(|_| data_error(device, "a change value does not fit the model"))?;
        }
    }
    Ok(())
}

fn plan_steps(plan: &PlanCli, patterns: &[String]) -> Vec<NativeStep> {
    plan.lines()
        .into_iter()
        .map(|line| NativeStep {
            text: line.to_owned(),
            sensitive: mask_line(line, patterns) != line,
        })
        .collect()
}

fn render_action(spec: &ActionSpec, values: &HashMap<&str, String>) -> String {
    let mut line = String::new();
    for piece in &spec.template {
        match piece {
            Piece::Text(text) => line.push_str(text),
            Piece::Argument(name) => {
                if let Some(value) = values.get(name.as_str()) {
                    line.push_str(value);
                }
            }
        }
    }
    line
}

fn argument_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

// ------------------------------------------------------------------ the backend

/// Built-in [`AdapterBackend`] driving generic CLI devices over SSH or Telnet via
/// `nos_connect::generic_cli_plugin::GenericCliPlugin` and `SupervisedCliSession`.
pub struct CliBackend {
    devices: Mutex<HashMap<String, Arc<Device>>>,
}

impl CliBackend {
    /// Creates a new built-in CLI backend instance.
    pub fn new() -> Result<Self, AdapterError> {
        Ok(Self {
            devices: Mutex::new(HashMap::new()),
        })
    }

    fn device(&self, name: &str) -> Result<Arc<Device>, AdapterError> {
        lock(&self.devices)
            .get(name)
            .cloned()
            .ok_or_else(|| AdapterError::NotConnected {
                device: name.to_owned(),
            })
    }

    async fn connect_device(
        &self,
        target: &ConnectionTarget,
        credentials: &Credentials,
    ) -> Result<Device, AdapterError> {
        let name = target.device.as_str();
        let settings = parse_settings(target)?;
        let password = secret_text(credentials, "password")
            .ok_or_else(|| auth_failed(name, "missing credential `password`"))?;
        let enable = secret_text(credentials, "enable_password");
        let yaml = read_text(&settings.declaration_file, "declaration_file").await?;
        let (context, modules) = load_model(&settings.yang_dir).await?;
        let plugin = GenericCliPlugin::from_yaml(&yaml, modules)
            .map_err(|_| invalid_setting("declaration_file", "the declaration is not valid"))?;
        let capabilities = plugin.capabilities();
        let rules = plugin
            .declaration()
            .session_rules()
            .with_capabilities(&capabilities);
        let mut secrets = vec![password.clone()];
        secrets.extend(enable.clone());
        let link = Arc::new(Link {
            device: name.to_owned(),
            host: target.address.clone(),
            port: target.port,
            wire: settings.wire,
            allow_telnet: settings.allow_telnet,
            user: credentials.username().to_owned(),
            password: Secret::new(password),
            enable: enable.map(Secret::new),
            fingerprint: target.host_fingerprint.clone(),
        });
        let session = open_session(&link, &rules).await?;
        tracing::debug!(device = %name, adapter = %plugin.name(), "CLI device connected");
        Ok(Device {
            name: name.to_owned(),
            plugin: Arc::new(plugin),
            context,
            link,
            rules,
            capabilities,
            secrets,
            actions: settings.actions,
            slot: tokio::sync::Mutex::new(Some(session)),
            revert_lock: tokio::sync::Mutex::new(()),
            book: Mutex::new(Book::default()),
        })
    }

    async fn do_get_config(&self, name: &str, filter: &[String]) -> Result<String, AdapterError> {
        let device = self.device(name)?;
        let mut paths = Vec::new();
        for text in filter {
            paths.push(
                DataPath::parse(text)
                    .map_err(|_| validation(name, "a filter path is not valid"))?,
            );
        }
        let plugin = Arc::clone(&device.plugin);
        let context = Arc::clone(&device.context);
        let tree = device
            .run(false, move |session| {
                read_isolated_config(plugin.as_ref(), session, &context)
            })
            .await?;
        let tree = if paths.is_empty() {
            tree
        } else {
            tree.extract(&paths)
        };
        Ok(encoder_json(&tree, &JsonEncodingOptions::default()))
    }

    async fn do_get_state(&self, name: &str, requested: &[String]) -> Result<String, AdapterError> {
        let device = self.device(name)?;
        let mut paths = Vec::new();
        for text in requested {
            paths.push(
                DataPath::parse(text).map_err(|_| validation(name, "a state path is not valid"))?,
            );
        }
        let plugin = Arc::clone(&device.plugin);
        let context = Arc::clone(&device.context);
        let tree = device
            .run(false, move |session| {
                plugin.read_state(session, &context, &paths)
            })
            .await?;
        let options = JsonEncodingOptions {
            scope: Scope::All,
            ..JsonEncodingOptions::default()
        };
        Ok(encoder_json(&tree, &options))
    }

    async fn do_prepare(
        &self,
        name: &str,
        transaction_id: &str,
        changes: &[Change],
        dry_run: bool,
    ) -> Result<PreparedPlan, AdapterError> {
        let device = self.device(name)?;
        if changes.len() > MAX_CHANGES as usize {
            return Err(AdapterError::LimitExceeded {
                limit: "changes per prepare".to_owned(),
                value: changes.len(),
                maximum: MAX_CHANGES as usize,
            });
        }
        let mut ordered: Vec<&Change> = changes.iter().collect();
        ordered.sort_by_key(|c| c.order);
        let plugin = Arc::clone(&device.plugin);
        let context = Arc::clone(&device.context);
        let current = device
            .run(false, move |session| {
                read_isolated_config(plugin.as_ref(), session, &context)
            })
            .await?;
        let mut desired = current.clone();
        for change in ordered {
            apply_change(name, &device.context, &mut desired, change)?;
        }
        let difference = diff(&current, &desired)
            .map_err(|_| validation(name, "the changes cannot be compared with the device"))?;
        let plan = build_cli_plan(device.plugin.as_ref(), &difference, &device.rules)
            .map_err(|e| device.map(e, false))?;
        let steps = plan_steps(&plan, &device.capabilities.secret_patterns);
        let nothing = plan.commands.is_empty();
        let token = {
            let mut book = lock(&device.book);
            let seq = book.next();
            let token = format!("cli-tx-{seq}");
            if !dry_run {
                evict(&mut book.prepared, |p| p.seq);
                book.prepared.insert(
                    transaction_id.to_owned(),
                    Prepared {
                        seq,
                        token: token.clone(),
                        diff: difference,
                    },
                );
            }
            token
        };
        Ok(PreparedPlan {
            token,
            plan: steps,
            nothing_to_do: nothing,
            warnings: Vec::new(),
        })
    }

    async fn do_commit(
        &self,
        name: &str,
        transaction_id: &str,
        token: &str,
    ) -> Result<CommitOutcome, AdapterError> {
        let device = self.device(name)?;
        // SOUTH-08: atomically consume the prepared entry under `device.book` BEFORE launching
        // any device I/O so two concurrent `commit` calls with the same token can never execute twice.
        let difference = {
            let mut book = lock(&device.book);
            match book.prepared.get(transaction_id) {
                Some(p) if p.token == token => book.prepared.remove(transaction_id).map(|p| p.diff),
                _ => None,
            }
        }
        .ok_or_else(|| validation(name, "unknown or stale prepared transaction"))?;

        let plugin = Arc::clone(&device.plugin);
        let work_diff = difference.clone();
        let device_name = name.to_owned();
        let cursor_sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cursor_out = Arc::clone(&cursor_sent);
        let result = device
            .run(true, move |session| {
                let res = apply_with_return(plugin.as_ref(), session, &work_diff, &device_name);
                cursor_out.store(session.cursor_plan(), Ordering::Relaxed);
                res
            })
            .await;
        let report = match result {
            Ok(report) => report,
            Err(error) => {
                if error.effect() != AdapterEffect::Unchanged {
                    let cursor = cursor_sent.load(Ordering::Relaxed);
                    let fallback_inverse =
                        build_cli_plan(device.plugin.as_ref(), &difference, &device.rules)
                            .ok()
                            .and_then(|plan| {
                                let command_parts = cursor
                                    .saturating_sub(plan.enter.len())
                                    .min(plan.commands.len());
                                if command_parts == 0 {
                                    Some(Vec::new())
                                } else {
                                    let sent_commands = &plan.commands[..command_parts];
                                    device
                                        .plugin
                                        .paired_inverse_commands(&difference, sent_commands)
                                        .ok()
                                        .map(|pairs| {
                                            let mut lines = plan.enter;
                                            lines.extend(pairs.into_iter().map(|(_, inv)| inv));
                                            lines.extend(plan.validate);
                                            lines.extend(plan.exit);
                                            lines
                                        })
                                }
                            });
                    let mut book = lock(&device.book);
                    let seq = book.next();
                    let revert_token = format!("cli-rv-{seq}");
                    evict(&mut book.reverts, |r| r.seq);
                    book.reverts.insert(
                        revert_token.clone(),
                        RevertRecord {
                            seq,
                            lines: fallback_inverse,
                            in_progress: false,
                            done: false,
                        },
                    );
                    if book.tx_reverts.len() >= MAX_KEPT {
                        book.tx_reverts.clear();
                    }
                    book.tx_reverts
                        .insert(transaction_id.to_owned(), revert_token);
                }
                return Err(error);
            }
        };
        let inverse = if report.plan.commands.is_empty() {
            Some(Vec::new())
        } else {
            device
                .plugin
                .paired_inverse_commands(&difference, &report.plan.commands)
                .ok()
                .map(|pairs| {
                    let mut lines = report.plan.enter.clone();
                    lines.extend(pairs.into_iter().map(|(_, inverse)| inverse));
                    lines.extend(report.plan.validate.clone());
                    lines.extend(report.plan.exit.clone());
                    lines
                })
        };
        let revert_token = {
            let mut book = lock(&device.book);
            book.tx_reverts.remove(transaction_id);
            let seq = book.next();
            let revert_token = format!("cli-rv-{seq}");
            evict(&mut book.reverts, |r| r.seq);
            book.reverts.insert(
                revert_token.clone(),
                RevertRecord {
                    seq,
                    in_progress: false,
                    done: report.parts == 0,
                    lines: inverse,
                },
            );
            revert_token
        };
        Ok(CommitOutcome {
            revert_token,
            steps_applied: u32::try_from(report.parts).unwrap_or(u32::MAX),
        })
    }

    async fn do_revert(
        &self,
        name: &str,
        transaction_id: &str,
        revert_token: &str,
    ) -> Result<(), AdapterError> {
        let device = self.device(name)?;
        let _revert_serial = device.revert_lock.lock().await;
        let (resolved_key, lines) = {
            let mut book = lock(&device.book);
            let key = if revert_token.is_empty() {
                book.tx_reverts.get(transaction_id).cloned()
            } else {
                Some(revert_token.to_owned())
            };
            let Some(key) = key else {
                return Err(AdapterError::RevertFailed {
                    device: name.to_owned(),
                    reason: "unknown revert token".to_owned(),
                    effect: AdapterEffect::Unchanged,
                });
            };
            match book.reverts.get_mut(&key) {
                None => {
                    return Err(AdapterError::RevertFailed {
                        device: name.to_owned(),
                        reason: "unknown revert token".to_owned(),
                        effect: AdapterEffect::Unchanged,
                    });
                }
                Some(record) if record.done => return Ok(()),
                Some(record) if record.in_progress => {
                    return Err(AdapterError::RevertFailed {
                        device: name.to_owned(),
                        reason: "revert already in progress".to_owned(),
                        effect: AdapterEffect::Uncertain,
                    });
                }
                Some(record) => match &record.lines {
                    Some(lines) => {
                        let cloned = lines.clone();
                        record.in_progress = true;
                        (key, cloned)
                    }
                    None => {
                        return Err(AdapterError::RevertUnsupported {
                            device: name.to_owned(),
                        });
                    }
                },
            }
        };
        struct InProgressGuard<'a> {
            book: &'a Mutex<Book>,
            key: String,
            completed: bool,
        }
        impl Drop for InProgressGuard<'_> {
            fn drop(&mut self) {
                if let Some(rec) = lock(self.book).reverts.get_mut(&self.key) {
                    rec.in_progress = false;
                    if self.completed {
                        rec.done = true;
                    }
                }
            }
        }
        let mut guard = InProgressGuard {
            book: &device.book,
            key: resolved_key,
            completed: false,
        };
        let outcome = device
            .run(true, move |session| {
                for line in &lines {
                    session.send_line(line)?;
                }
                Ok(())
            })
            .await;
        match outcome {
            Ok(()) => {
                guard.completed = true;
                Ok(())
            }
            Err(error) => Err(AdapterError::RevertFailed {
                device: name.to_owned(),
                reason: safe_text(&error.to_string(), &device.secrets),
                effect: AdapterEffect::Uncertain,
            }),
        }
    }

    async fn do_fingerprint(&self, name: &str) -> Result<FingerprintValue, AdapterError> {
        let device = self.device(name)?;
        let plugin = Arc::clone(&device.plugin);
        let context = Arc::clone(&device.context);
        let value = device
            .run(false, move |session| {
                plugin.config_fingerprint(session, &context)
            })
            .await?;
        Ok(FingerprintValue {
            kind: FingerprintKind::HashOfConfig,
            value,
            taken_at_ms: now_ms(),
        })
    }

    async fn do_action(
        &self,
        name: &str,
        path: &str,
        input_json: &str,
    ) -> Result<String, AdapterError> {
        let device = self.device(name)?;
        let Some(spec) = device.actions.get(path) else {
            return Err(AdapterError::NotSupported {
                operation: "unknown action".to_owned(),
            });
        };
        let input: Value = serde_json::from_str(input_json)
            .map_err(|_| validation(name, "the action input is not valid JSON"))?;
        let Value::Object(top) = input else {
            return Err(validation(name, "the action input must be an object"));
        };
        let mut members = top
            .iter()
            .filter(|(key, _)| key.as_str() == "input" || key.ends_with(":input"));
        let (Some((_, Value::Object(arguments))), None) = (members.next(), members.next()) else {
            return Err(validation(
                name,
                "the action input needs one `input` object",
            ));
        };
        if top.len() != 1 || arguments.len() != spec.inputs.len() {
            return Err(validation(
                name,
                "the action arguments do not match its inputs",
            ));
        }
        let mut values: HashMap<&str, String> = HashMap::new();
        for (input_name, regex) in &spec.inputs {
            let text = arguments
                .get(input_name)
                .and_then(argument_text)
                .ok_or_else(|| validation(name, "an action argument is missing or not a scalar"))?;
            if text.chars().count() > MAX_ARGUMENT_CHARS
                || !control_free(&text)
                || !regex.is_match(&text)
            {
                return Err(validation(name, "an action argument is refused"));
            }
            values.insert(input_name.as_str(), text);
        }
        let line = render_action(spec, &values);
        if line.chars().count() > MAX_LINE_CHARS || !control_free(&line) {
            return Err(validation(name, "the action command is not valid"));
        }
        let output = device
            .run(true, move |session| session.send_line(&line))
            .await?;
        let mut result = Map::new();
        if let Some(pattern) = &spec.output {
            let found = output
                .lines()
                .find_map(|l| pattern.captures(l.trim()))
                .ok_or_else(|| AdapterError::RejectedByDevice {
                    device: name.to_owned(),
                    message: "the action output is not recognized".to_owned(),
                    effect: AdapterEffect::Uncertain,
                })?;
            for (key, value) in found {
                result.insert(key, Value::String(value));
            }
        }
        let key = if spec.module.is_empty() {
            "output".to_owned()
        } else {
            format!("{}:output", spec.module)
        };
        let mut document = Map::new();
        document.insert(key, Value::Object(result));
        Ok(Value::Object(document).to_string())
    }
}

impl AdapterBackend for CliBackend {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        Box::pin(async move {
            let (names, native, rollback, actions) = {
                let devices = lock(&self.devices);
                let mut names: Vec<String> = devices
                    .values()
                    .map(|d| d.plugin.name().to_owned())
                    .collect();
                names.sort();
                names.dedup();
                let native = !devices.is_empty()
                    && devices
                        .values()
                        .all(|d| d.capabilities.rollback == RollbackCapabilities::NativeCommit);
                let rank = |r: RollbackCapabilities| match r {
                    RollbackCapabilities::NativeCommit => 2,
                    RollbackCapabilities::InverseCommands => 1,
                    RollbackCapabilities::NoneValue => 0,
                };
                let weakest = devices
                    .values()
                    .map(|d| d.capabilities.rollback)
                    .min_by_key(|r| rank(*r));
                let rollback = match weakest {
                    Some(RollbackCapabilities::NativeCommit) => RollbackStrategy::Native,
                    Some(RollbackCapabilities::InverseCommands) => {
                        RollbackStrategy::InverseCommands
                    }
                    _ => RollbackStrategy::None,
                };
                (
                    names,
                    native,
                    rollback,
                    devices.values().any(|d| !d.actions.is_empty()),
                )
            };
            let adapter_name = if names.is_empty() {
                PACKAGE.to_owned()
            } else {
                format!("{PACKAGE}:{}", names.join(","))
            };
            Ok(Capabilities {
                protocol_version: 1,
                adapter_name,
                adapter_version: env!("CARGO_PKG_VERSION").to_owned(),
                atomic_commit: native,
                rollback,
                fingerprint: FingerprintKind::HashOfConfig,
                fingerprint_cheap: false,
                notifications: false,
                state_data: true,
                actions,
                needs_full_config: false,
                max_changes_per_prepare: MAX_CHANGES,
                native_plan_language: "cli".to_owned(),
                settings_schema_json: settings_schema(),
            })
        })
    }

    fn connect<'a>(
        &'a self,
        target: &'a ConnectionTarget,
        credentials: &'a Credentials,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            let device = self.connect_device(target, credentials).await?;
            lock(&self.devices).insert(target.device.clone(), Arc::new(device));
            Ok(())
        })
    }

    fn disconnect<'a>(&'a self, device: &'a str) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            lock(&self.devices).remove(device);
            Ok(())
        })
    }

    fn get_config<'a>(
        &'a self,
        device: &'a str,
        filter: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move { self.do_get_config(device, filter).await })
    }

    fn get_state<'a>(
        &'a self,
        device: &'a str,
        paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move { self.do_get_state(device, paths).await })
    }

    fn prepare<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        changes: &'a [Change],
        _desired_config_json: Option<&'a str>,
        dry_run: bool,
    ) -> BackendFuture<'a, Result<PreparedPlan, AdapterError>> {
        Box::pin(async move {
            self.do_prepare(device, transaction_id, changes, dry_run)
                .await
        })
    }

    fn commit<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        token: &'a str,
    ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>> {
        Box::pin(async move { self.do_commit(device, transaction_id, token).await })
    }

    fn abort<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            if let Ok(handle) = self.device(device) {
                let mut book = lock(&handle.book);
                if book
                    .prepared
                    .get(transaction_id)
                    .is_some_and(|p| p.token == token)
                {
                    book.prepared.remove(transaction_id);
                }
            }
            Ok(())
        })
    }

    fn revert<'a>(
        &'a self,
        device: &'a str,
        transaction_id: &'a str,
        revert_token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move { self.do_revert(device, transaction_id, revert_token).await })
    }

    fn fingerprint<'a>(
        &'a self,
        device: &'a str,
    ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>> {
        Box::pin(async move { self.do_fingerprint(device).await })
    }

    fn action<'a>(
        &'a self,
        device: &'a str,
        path: &'a str,
        input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move { self.do_action(device, path, input_json).await })
    }

    fn notifications<'a>(
        &'a self,
        _devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        Box::pin(async move {
            Err(AdapterError::NotSupported {
                operation: "notifications".to_owned(),
            })
        })
    }

    fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>> {
        Box::pin(async move {
            let connected = lock(&self.devices).len();
            Ok(PingOutcome {
                adapter_time_ms: now_ms(),
                devices_connected: u32::try_from(connected).unwrap_or(u32::MAX),
            })
        })
    }
}

/// Factory called by [`crate::builtin::create`] for `BuiltinKind::Cli`.
pub fn create() -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    Ok(Arc::new(CliBackend::new()?))
}

#[cfg(test)]
mod tests {
    use super::rx::Regex;

    #[test]
    fn whole_match_anchors_the_pattern() {
        let regex = Regex::whole("[a-z0-9-]{1,8}");
        assert!(regex.as_ref().is_ok_and(|r| r.is_match("eth-0")));
        assert!(regex.as_ref().is_ok_and(|r| !r.is_match("eth0; reload")));
        assert!(regex.as_ref().is_ok_and(|r| !r.is_match("eth0\nreload")));
        assert!(regex.as_ref().is_ok_and(|r| !r.is_match("")));
    }

    #[test]
    fn named_groups_are_returned() {
        let regex = Regex::new(r"^(?P<cleared>\d+) counters cleared$");
        let found = regex.ok().and_then(|r| r.captures("12 counters cleared"));
        assert_eq!(found, Some(vec![("cleared".to_owned(), "12".to_owned())]));
    }

    #[test]
    fn alternation_and_backtracking_work() {
        let regex = Regex::new("^(a|ab)(c|bcd)$");
        assert!(regex.as_ref().is_ok_and(|r| r.is_match("abcd")));
        assert!(regex.as_ref().is_ok_and(|r| !r.is_match("abd")));
    }

    #[test]
    fn bad_expressions_are_refused_and_pathological_ones_stop() {
        assert!(Regex::new("(unclosed").is_err());
        assert!(Regex::new("[abc").is_err());
        assert!(Regex::new("a**").is_err());
        assert!(Regex::new(r"\q").is_err());
        let regex = Regex::new("^(a+)+$");
        let text = format!("{}b", "a".repeat(200));
        assert!(regex.as_ref().is_ok_and(|r| !r.is_match(&text)));
    }

    #[test]
    fn south09_read_until_enforces_memory_ceiling_and_handles_chunked_banner_linearly() {
        use super::{
            AdapterError, ConnectionError, Duration, Instant, MAX_LOGIN_BYTES, TransportCli,
            ends_with_prompt, read_until,
        };
        use std::collections::VecDeque;

        struct ChunkedTransport {
            chunks: VecDeque<Vec<u8>>,
        }
        impl TransportCli for ChunkedTransport {
            fn write(&mut self, _bytes: &[u8]) -> Result<(), ConnectionError> {
                Ok(())
            }
            fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
                self.chunks
                    .pop_front()
                    .ok_or(ConnectionError::ClosedSession)
            }
        }

        // 1. Oversized infinite stream without prompt is rejected at MAX_LOGIN_BYTES.
        let mut flood = ChunkedTransport {
            chunks: (0..80).map(|_| vec![b'x'; 1024]).collect(),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let flood_res = read_until(&mut flood, deadline, "r1", &ends_with_prompt);
        assert!(matches!(
            flood_res,
            Err(AdapterError::LimitExceeded {
                maximum,
                ..
            }) if maximum == MAX_LOGIN_BYTES
        ));

        // 2. Multi-chunk banner ending with prompt returns full cleaned output accurately.
        let mut ok_transport = ChunkedTransport {
            chunks: (0..32)
                .map(|i| format!("Banner line {i}\r\n").into_bytes())
                .chain([b"router-01".to_vec(), b"# ".to_vec()])
                .collect(),
        };
        let ok_res = read_until(&mut ok_transport, deadline, "r1", &ends_with_prompt);
        assert!(ok_res.is_ok());
        if let Ok(cleaned) = ok_res {
            assert!(cleaned.contains("Banner line 0"));
            assert!(cleaned.contains("Banner line 31"));
            assert!(cleaned.trim_end().ends_with("router-01#"));
        }
    }

    #[tokio::test]
    async fn south01_cli_rejects_empty_revert_after_success_and_bounds_failed_commit_undo() {
        use super::*;
        use std::collections::VecDeque;

        struct ScriptedCliTransport {
            replies: VecDeque<Result<Vec<u8>, ConnectionError>>,
        }
        impl TransportCli for ScriptedCliTransport {
            fn write(&mut self, _bytes: &[u8]) -> Result<(), ConnectionError> {
                Ok(())
            }
            fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
                self.replies
                    .pop_front()
                    .unwrap_or(Err(ConnectionError::ClosedSession))
            }
        }

        let yang = r#"
            module m {
                yang-version 1.1;
                namespace "urn:test:cli";
                prefix m;
                container sys {
                    leaf host { type string; }
                    leaf motd { type string; }
                }
            }
        "#;
        let decl = r#"
name: test-cli
prompts: { user: '^\S+>\s?$', privileged: '^\S+#\s?$', config: '^\S+#\s?$' }
modes: { enter_config: ["configure terminal"], exit_config: ["end"], validate: [], commit: [], abort: [] }
errors: ['^% Invalid']
ignore: []
command_timeout_ms: 5000
show:
  - path: /m:sys/host
    command: "show running-config"
    parser: { type: regex_lines, pattern: '^hostname (?P<h>\S+)$', leaf: host }
config:
  - path: /m:sys/host
    create: ["hostname {value}"]
    delete: ["no hostname"]
    inverse: { create: ["no hostname {value}"], delete: ["hostname {value}"] }
    depends_on: []
  - path: /m:sys/motd
    create: ["banner {value}"]
    delete: ["no banner"]
    inverse: { create: ["no banner {value}"], delete: ["banner {value}"] }
    depends_on: ["/m:sys/host"]
leaves: {}
"#;
        let b_res = ContextBuilder::new().add_module_text(yang, FormatSource::Yang);
        assert!(b_res.is_ok());
        let Ok(builder) = b_res else {
            return;
        };
        let c_res = builder.compile();
        assert!(c_res.is_ok());
        let Ok(compiled) = c_res else {
            return;
        };
        let context = Arc::new(compiled);
        let modules = vec![ModuleYang {
            name: "m".into(),
            revision: None,
            text: yang.into(),
        }];
        let p_res = GenericCliPlugin::from_yaml(decl, modules);
        assert!(p_res.is_ok());
        let Ok(plugin) = p_res else {
            return;
        };
        let capabilities = plugin.capabilities();
        let rules = plugin
            .declaration()
            .session_rules()
            .with_capabilities(&capabilities);

        let backend_res = CliBackend::new();
        assert!(backend_res.is_ok());
        let Ok(backend) = backend_res else {
            return;
        };
        let link = Arc::new(Link {
            device: "sw1".into(),
            host: "127.0.0.1".into(),
            port: 22,
            wire: Wire::Telnet,
            allow_telnet: true,
            user: "u".into(),
            password: Secret::new("p".into()),
            enable: None,
            fingerprint: None,
        });

        // 1) Partial failed commit: `configure terminal` succeeds, command 1 (`hostname r2`) fails
        //    on transport close AND rollback fails -> effect Uncertain.
        //    Command 2 (`banner hi`) was NEVER sent, so `no banner` must NOT appear in fallback undo!
        let first_cmd_fails = SupervisedCliSession::new_value(
            Box::new(ScriptedCliTransport {
                replies: VecDeque::from([
                    Ok(b"router#".to_vec()),             // resynchronize()
                    Ok(b"router#".to_vec()),             // configure terminal
                    Err(ConnectionError::ClosedSession), // command 1 (`hostname r2`) fails; command 2 (`banner hi`) NEVER sent!
                ]),
            }),
            rules.clone(),
        );
        let dev = Arc::new(Device {
            name: "sw1".into(),
            plugin: Arc::new(plugin),
            context: Arc::clone(&context),
            link,
            rules: rules.clone(),
            capabilities,
            secrets: Vec::new(),
            actions: BTreeMap::new(),
            slot: tokio::sync::Mutex::new(Some(first_cmd_fails)),
            revert_lock: tokio::sync::Mutex::new(()),
            book: Mutex::new(Book::default()),
        });
        lock(&backend.devices).insert("sw1".into(), Arc::clone(&dev));

        let empty_tree = DataTree::new(Arc::clone(&context));
        let mut desired_tree = DataTree::new(Arc::clone(&context));
        let ph = DataPath::parse("/m:sys/host");
        let pm = DataPath::parse("/m:sys/motd");
        assert!(ph.is_ok() && pm.is_ok());
        let (Ok(ph), Ok(pm)) = (ph, pm) else {
            return;
        };
        assert!(desired_tree.define_text(&ph, "r2").is_ok());
        assert!(desired_tree.define_text(&pm, "hi").is_ok());
        let diff_res = diff(&empty_tree, &desired_tree);
        assert!(diff_res.is_ok());
        let Ok(two_diff) = diff_res else {
            return;
        };
        {
            let mut book = lock(&dev.book);
            book.prepared.insert(
                "tx-first-fail".into(),
                Prepared {
                    seq: 1,
                    token: "tok-2".into(),
                    diff: two_diff,
                },
            );
        }
        let fail_res_2 = backend.do_commit("sw1", "tx-first-fail", "tok-2").await;
        assert!(fail_res_2.is_err());
        {
            let book = lock(&dev.book);
            let mapped = book.tx_reverts.get("tx-first-fail").cloned();
            assert!(mapped.is_some());
            if let Some(rv_tok) = mapped {
                let lines = book
                    .reverts
                    .get(&rv_tok)
                    .and_then(|r| r.lines.clone())
                    .unwrap_or_default();
                assert!(
                    lines.iter().any(|l| l == "no hostname r2"),
                    "sent command 1 must be in fallback undo: {lines:?}"
                );
                assert!(
                    !lines.iter().any(|l| l.contains("banner")),
                    "unsent command 2 must NEVER be in fallback undo: {lines:?}"
                );
            }
        }

        // 2) Succeeded commit: `revert` with `revert_token = ""` MUST be rejected!
        let mut one_tree = DataTree::new(Arc::clone(&context));
        assert!(one_tree.define_text(&ph, "r3").is_ok());
        let one_diff_res = diff(&empty_tree, &one_tree);
        assert!(one_diff_res.is_ok());
        let Ok(one_diff) = one_diff_res else {
            return;
        };
        let ok_session = SupervisedCliSession::new_value(
            Box::new(ScriptedCliTransport {
                replies: VecDeque::from([
                    Ok(b"router#".to_vec()), // resynchronize()
                    Ok(b"router#".to_vec()), // configure terminal
                    Ok(b"router#".to_vec()), // hostname r3
                    Ok(b"router#".to_vec()), // end
                    Ok(b"router#".to_vec()), // resynchronize() for real revert
                    Ok(b"router#".to_vec()), // configure terminal (revert)
                    Ok(b"router#".to_vec()), // no hostname (revert)
                    Ok(b"router#".to_vec()), // end (revert)
                ]),
            }),
            rules,
        );
        *dev.slot.lock().await = Some(ok_session);
        {
            let mut book = lock(&dev.book);
            book.prepared.insert(
                "tx-ok".into(),
                Prepared {
                    seq: 3,
                    token: "tok-ok".into(),
                    diff: one_diff,
                },
            );
        }
        let ok_commit = backend.do_commit("sw1", "tx-ok", "tok-ok").await;
        assert!(ok_commit.is_ok());
        if let Ok(committed) = ok_commit {
            // Empty revert_token MUST fail after succeeded commit!
            let spoof = backend.do_revert("sw1", "tx-ok", "").await;
            assert!(
                matches!(spoof, Err(AdapterError::RevertFailed { .. })),
                "empty revert_token must be rejected after succeeded commit"
            );
            // Real revert_token succeeds!
            let genuine = backend
                .do_revert("sw1", "tx-ok", &committed.revert_token)
                .await;
            assert!(genuine.is_ok());
        }
    }
}
