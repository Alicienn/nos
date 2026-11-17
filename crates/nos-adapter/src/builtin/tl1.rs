//! Built-in declarative TL1 adapter (`runtime.type: builtin`, `kind: tl1`).
//!
//! The adapter drives a TL1 device (GR-831 style) over plain TCP or SSH. Two files describe the
//! device; both are read from the paths of the profile settings:
//!
//! - `mapping_file`: the YAML mapping between YANG lists and TL1 commands (`RTRV`, `ENT`, `ED`,
//!   `DLT`), the login, the autonomous messages and the lines to ignore;
//! - `yang_dir`: the directory holding the `.yang` modules of the model.
//!
//! Other settings: `transport` (`ssh`, the default, or `tcp`), `tid` (target identifier written in
//! every command, empty by default), `command_timeout_ms`, `keepalive_ms` (idle traffic period, off
//! by default) and `actions` (`{"/module:name": {verb, aid, params, inputs, output}}`). Any other
//! key is refused. Secrets: the user name of the credentials and the secret named by
//! `login.password_param` of the mapping. Nothing secret is written to a log, an error, a plan
//! display or a `Debug` output.
//!
//! TL1 has no transaction. `commit` sends the commands of the prepared plan one at a time; when one
//! fails, the inverse commands of the ones the device accepted are sent in reverse order. The
//! inverses are computed at `prepare` time from the configuration read then, and the revert token
//! of a successful commit holds the same inverses.
//!
//! One session per device is kept. Only one command is in flight at a time: a caller waits for the
//! session while another command waits for its answer. The autonomous messages are read all the
//! time and published, through the declared rules, to the `Notifications` streams.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json, encoder_json,
};
use nos_data::path::DataPath;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use nos_yang::schema::{NodeKind, NodeSchema, TypeKind};
use russh::ChannelMsg;
use russh::client::{self, Handler};
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

use super::tl1_codec::{
    Tl1CodecError, Tl1CompletionCode, Tl1Decoder, Tl1Message, Tl1Severity, encode_command,
};
use crate::backend::{
    AdapterBackend, AdapterNotification, BackendFuture, Capabilities, Change, ChangeOp,
    CommitOutcome, ConnectionTarget, FingerprintKind, FingerprintValue, NativeStep,
    NotificationKind, NotificationSeverity, NotificationStream, PingOutcome, PreparedPlan,
    RollbackStrategy,
};
use crate::credentials::Credentials;
use crate::errors::{AdapterEffect, AdapterError};

const PACKAGE: &str = "tl1";
const MAX_CHANGES: u32 = 1_000;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_MODEL_FILES: usize = 256;
const MAX_KEPT: usize = 1_024;
const MAX_ARGUMENT_CHARS: usize = 256;
const MAX_MESSAGE_CHARS: usize = 300;
const MAX_NOTE_CHARS: usize = 200;
const MAX_NATIVE_TEXT_CHARS: usize = 1_024;
const MAX_VERB_CHARS: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_COMMAND_TIMEOUT_MS: u64 = 600_000;
const MIN_KEEPALIVE_MS: u64 = 10;
const MAX_KEEPALIVE_MS: u64 = 3_600_000;
const INCOMING_QUEUE: usize = 256;
const NOTIFICATION_QUEUE: usize = 1_024;
const DEFAULT_KEEPALIVE_VERB: &str = "RTRV-HDR";
const SETTING_KEYS: [&str; 7] = [
    "mapping_file",
    "yang_dir",
    "transport",
    "tid",
    "command_timeout_ms",
    "keepalive_ms",
    "actions",
];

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

/// Text safe to put in an error: the known secrets are replaced, control characters dropped and
/// the length bounded.
fn safe_text(text: &str, secrets: &[String], limit: usize) -> String {
    let mut out = text.to_owned();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        out = out.replace(secret.as_str(), "***");
    }
    out.chars()
        .filter(|c| !c.is_control())
        .take(limit)
        .collect()
}

fn control_free(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}')
}

/// Splits `text` on `separator`, except inside double quotes (where `\` escapes the next
/// character).
fn split_unquoted(text: &str, separator: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            escaped = false;
        } else if in_quote && c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_quote = !in_quote;
        } else if !in_quote && c == separator {
            parts.push(std::mem::take(&mut current));
            continue;
        }
        current.push(c);
    }
    parts.push(current);
    parts
}

/// Removes the double quotes around a value and resolves their escapes.
fn unquote(text: &str) -> String {
    let trimmed = text.trim();
    let Some(inner) = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return trimmed.to_owned();
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

// ------------------------------------------------------------------ settings

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    Ssh,
    Tcp,
}

/// A piece of a command template.
#[derive(Debug, Clone)]
enum Piece {
    Text(String),
    Var(String),
}

/// A command text with `{name}` placeholders (`{{` and `}}` are literal braces).
#[derive(Debug, Clone, Default)]
struct Template {
    pieces: Vec<Piece>,
}

impl Template {
    /// Parses `text`; every placeholder must satisfy `allowed`.
    fn parse(text: &str, allowed: &dyn Fn(&str) -> bool) -> Result<Template, String> {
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
                    if !allowed(&name) {
                        return Err(format!(
                            "unknown placeholder {}",
                            safe_text(&name, &[], MAX_ARGUMENT_CHARS)
                        ));
                    }
                    if !current.is_empty() {
                        pieces.push(Piece::Text(std::mem::take(&mut current)));
                    }
                    pieces.push(Piece::Var(name));
                }
                '}' => return Err("unbalanced brace".to_owned()),
                c => current.push(c),
            }
        }
        if !current.is_empty() {
            pieces.push(Piece::Text(current));
        }
        Ok(Template { pieces })
    }

    /// The text with every placeholder replaced; `None` when one has no value.
    fn render(&self, lookup: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        let mut out = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => out.push_str(text),
                Piece::Var(name) => out.push_str(&lookup(name)?),
            }
        }
        Some(out)
    }

    fn vars(&self) -> impl Iterator<Item = &str> {
        self.pieces.iter().filter_map(|piece| match piece {
            Piece::Var(name) => Some(name.as_str()),
            Piece::Text(_) => None,
        })
    }
}

#[derive(Debug)]
struct ActionSpec {
    module: String,
    verb: String,
    aid: Template,
    params: Vec<Template>,
    inputs: Vec<(String, rx::Regex)>,
    output: Option<rx::Regex>,
}

#[derive(Debug)]
struct Settings {
    mapping_file: PathBuf,
    yang_dir: PathBuf,
    wire: Wire,
    tid: String,
    command_timeout: Duration,
    keepalive: Option<Duration>,
    actions: BTreeMap<String, ActionSpec>,
}

/// A verb is a short word of letters, digits, `-` and `_`.
fn check_verb(device: &str, verb: &str) -> Result<(), AdapterError> {
    let valid = !verb.is_empty()
        && verb.chars().count() <= MAX_VERB_CHARS
        && verb
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if valid {
        Ok(())
    } else {
        Err(validation(
            device,
            &format!(
                "verb {} is not valid",
                safe_text(verb, &[], MAX_ARGUMENT_CHARS)
            ),
        ))
    }
}

fn parse_actions(
    device: &str,
    value: &Value,
) -> Result<BTreeMap<String, ActionSpec>, AdapterError> {
    let bad = |what: &str| validation(device, &format!("actions: {what}"));
    let Value::Object(map) = value else {
        return Err(bad("expected an object"));
    };
    let mut actions = BTreeMap::new();
    for (path, spec) in map {
        let name = path.trim_start_matches('/');
        let module = name.split_once(':').map(|(m, _)| m).unwrap_or("");
        if name.is_empty() || name.contains('/') || name.contains('[') {
            return Err(bad("only `/module:name` actions are supported"));
        }
        let Value::Object(spec) = spec else {
            return Err(bad("an action must be an object"));
        };
        if let Some(unknown) = spec
            .keys()
            .find(|k| !["verb", "aid", "params", "inputs", "output"].contains(&k.as_str()))
        {
            return Err(bad(&format!(
                "unknown key {}",
                safe_text(unknown, &[], MAX_ARGUMENT_CHARS)
            )));
        }
        let mut inputs = Vec::new();
        match spec.get("inputs") {
            None | Some(Value::Null) => {}
            Some(Value::Object(declared)) => {
                for (input, pattern) in declared {
                    let Value::String(pattern) = pattern else {
                        return Err(bad("an input pattern must be a text"));
                    };
                    let regex = rx::Regex::whole(pattern)
                        .map_err(|_| bad("an input pattern is not valid"))?;
                    inputs.push((input.clone(), regex));
                }
            }
            Some(_) => return Err(bad("`inputs` must be an object")),
        }
        let allowed = |var: &str| inputs.iter().any(|(n, _)| n == var);
        let verb = match spec.get("verb") {
            Some(Value::String(verb)) => verb.clone(),
            _ => return Err(bad("an action needs a `verb`")),
        };
        check_verb(device, &verb)?;
        let aid = match spec.get("aid") {
            None | Some(Value::Null) => Template::default(),
            Some(Value::String(text)) => Template::parse(text, &allowed).map_err(|m| bad(&m))?,
            Some(_) => return Err(bad("`aid` must be a text")),
        };
        let mut params = Vec::new();
        match spec.get("params") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    let Value::String(text) = item else {
                        return Err(bad("a parameter must be a text"));
                    };
                    params.push(Template::parse(text, &allowed).map_err(|m| bad(&m))?);
                }
            }
            Some(_) => return Err(bad("`params` must be a list")),
        }
        let output = match spec.get("output") {
            None | Some(Value::Null) => None,
            Some(Value::String(pattern)) => {
                Some(rx::Regex::new(pattern).map_err(|_| bad("the output pattern is not valid"))?)
            }
            Some(_) => return Err(bad("`output` must be a text")),
        };
        actions.insert(
            path.clone(),
            ActionSpec {
                module: module.to_owned(),
                verb,
                aid,
                params,
                inputs,
                output,
            },
        );
    }
    Ok(actions)
}

fn absolute_path(
    device: &str,
    map: &Map<String, Value>,
    key: &str,
) -> Result<PathBuf, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Err(validation(device, &format!("{key} is required"))),
        Some(Value::String(text)) if !text.is_empty() => {
            let path = PathBuf::from(text);
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(validation(
                    device,
                    &format!("{key} must be an absolute path"),
                ))
            }
        }
        Some(_) => Err(validation(device, &format!("{key} must be a text"))),
    }
}

fn duration_ms(
    device: &str,
    map: &Map<String, Value>,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Option<Duration>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => match number.as_u64() {
            Some(ms) if (min..=max).contains(&ms) => Ok(Some(Duration::from_millis(ms))),
            _ => Err(validation(
                device,
                &format!("{key} must be an integer from {min} to {max}"),
            )),
        },
        Some(_) => Err(validation(
            device,
            &format!("{key} must be a positive integer"),
        )),
    }
}

fn parse_settings(target: &ConnectionTarget) -> Result<Settings, AdapterError> {
    let device = target.device.as_str();
    if target.settings_json.len() > 1024 * 1024 {
        return Err(validation(device, "settings are too big"));
    }
    let value: Value = serde_json::from_str(&target.settings_json)
        .map_err(|_| validation(device, "settings are not valid JSON"))?;
    let Value::Object(map) = value else {
        return Err(validation(device, "settings must be an object"));
    };
    if let Some(unknown) = map.keys().find(|k| !SETTING_KEYS.contains(&k.as_str())) {
        return Err(validation(
            device,
            &format!(
                "unknown setting {}",
                safe_text(unknown, &[], MAX_ARGUMENT_CHARS)
            ),
        ));
    }
    let wire = match map.get("transport") {
        None | Some(Value::Null) => Wire::Ssh,
        Some(Value::String(text)) if text == "ssh" => Wire::Ssh,
        Some(Value::String(text)) if text == "tcp" => Wire::Tcp,
        Some(_) => return Err(validation(device, "transport must be `ssh` or `tcp`")),
    };
    let tid = match map.get("tid") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(_) => return Err(validation(device, "tid must be a text")),
    };
    let command_timeout = duration_ms(
        device,
        &map,
        "command_timeout_ms",
        1,
        MAX_COMMAND_TIMEOUT_MS,
    )?
    .unwrap_or(DEFAULT_COMMAND_TIMEOUT);
    let keepalive = duration_ms(
        device,
        &map,
        "keepalive_ms",
        MIN_KEEPALIVE_MS,
        MAX_KEEPALIVE_MS,
    )?;
    let actions = match map.get("actions") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(value) => parse_actions(device, value)?,
    };
    Ok(Settings {
        mapping_file: absolute_path(device, &map, "mapping_file")?,
        yang_dir: absolute_path(device, &map, "yang_dir")?,
        wire,
        tid,
        command_timeout,
        keepalive,
        actions,
    })
}

fn settings_schema() -> String {
    json!({
        "type": "object",
        "required": ["mapping_file", "yang_dir"],
        "additionalProperties": false,
        "properties": {
            "mapping_file": { "type": "string" },
            "yang_dir": { "type": "string" },
            "transport": { "type": "string", "enum": ["ssh", "tcp"] },
            "tid": { "type": "string" },
            "command_timeout_ms": { "type": "integer", "minimum": 1 },
            "keepalive_ms": { "type": "integer", "minimum": MIN_KEEPALIVE_MS },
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

async fn read_text(device: &str, path: &Path, field: &str) -> Result<String, AdapterError> {
    let size = tokio::fs::metadata(path)
        .await
        .map_err(|_| validation(device, &format!("{field}: the file cannot be read")))?
        .len();
    if size > MAX_FILE_BYTES {
        return Err(validation(device, &format!("{field}: the file is too big")));
    }
    tokio::fs::read_to_string(path)
        .await
        .map_err(|_| validation(device, &format!("{field}: the file cannot be read")))
}

/// Reads the `.yang` files of `dir` (sorted by name) and compiles them.
async fn load_model(device: &str, dir: &Path) -> Result<Arc<YangContext>, AdapterError> {
    let field = "yang_dir";
    let unreadable = || validation(device, "yang_dir: the directory cannot be read");
    let mut entries = tokio::fs::read_dir(dir).await.map_err(|_| unreadable())?;
    let mut files = Vec::new();
    while let Some(entry) = entries.next_entry().await.map_err(|_| unreadable())? {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("yang") && path.is_file() {
            files.push(path);
        }
        if files.len() > MAX_MODEL_FILES {
            return Err(validation(device, "yang_dir: too many model files"));
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(validation(device, "yang_dir: no .yang file found"));
    }
    let mut builder = ContextBuilder::new();
    for file in files {
        let text = read_text(device, &file, field).await?;
        builder = builder
            .add_module_text(&text, FormatSource::Yang)
            .map_err(|_| validation(device, "yang_dir: a model file is not valid"))?;
    }
    let context = builder
        .compile()
        .map_err(|_| validation(device, "yang_dir: the model cannot be compiled"))?;
    Ok(Arc::new(context))
}

// ------------------------------------------------------------------ paths and leaf values

/// A step of a data path: the local name and the optional `[key='value']` predicate.
#[derive(Debug, Clone)]
struct Seg {
    module: Option<String>,
    name: String,
    predicate: Option<(String, String)>,
}

fn parse_predicate(text: &str) -> Result<(String, String), String> {
    let inner = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(|| "a path predicate is not valid".to_owned())?;
    let (name, value) = inner
        .split_once('=')
        .ok_or_else(|| "a path predicate is not valid".to_owned())?;
    let quote = value.chars().next();
    let quoted = matches!(quote, Some('\'') | Some('"'))
        && value.len() >= 2
        && value.ends_with(quote.unwrap_or('\''));
    if !quoted {
        return Err("a path predicate value must be quoted".to_owned());
    }
    let content = value.get(1..value.len() - 1).unwrap_or_default();
    if content.contains(['\'', '"']) {
        return Err("a path predicate value cannot hold a quote".to_owned());
    }
    let name = name.trim().rsplit(':').next().unwrap_or_default();
    Ok((name.to_owned(), content.to_owned()))
}

/// Parses `/module:name/name[key='value']` (one predicate at most per step).
fn parse_path(text: &str) -> Result<Vec<Seg>, String> {
    let body = text
        .strip_prefix('/')
        .ok_or_else(|| "a path must start with `/`".to_owned())?;
    let mut raw = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut bracket = false;
    for c in body.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') if bracket => quote = Some(c),
            (None, '[') => bracket = true,
            (None, ']') => bracket = false,
            (None, '/') if !bracket => {
                raw.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    raw.push(current);
    let mut segs = Vec::new();
    for item in raw {
        let (head, predicate) = match item.find('[') {
            Some(at) => {
                let (head, tail) = item.split_at(at);
                (head, Some(parse_predicate(tail)?))
            }
            None => (item.as_str(), None),
        };
        if head.is_empty() || head.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("a path step is not valid".to_owned());
        }
        let (module, name) = match head.split_once(':') {
            Some((module, name)) => (Some(module.to_owned()), name.to_owned()),
            None => (None, head.to_owned()),
        };
        segs.push(Seg {
            module,
            name,
            predicate,
        });
    }
    Ok(segs)
}

/// How the value of a leaf is written in JSON (RFC 7951).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafKind {
    Number,
    Boolean,
    Empty,
    Union,
    Text,
}

/// The schema node at the end of `segs` (the lists need no key here, unlike `DataPath::resolve`).
fn schema_node<'c>(context: &'c YangContext, segs: &[Seg]) -> Option<NodeSchema<'c>> {
    let mut node: Option<NodeSchema<'c>> = None;
    for seg in segs {
        node = match node {
            None => {
                let module = seg.module.as_deref()?;
                context.node(&format!("/{module}:{}", seg.name)).ok()
            }
            Some(parent) => {
                let module = seg.module.as_deref().unwrap_or_else(|| parent.module());
                parent.child(Some(module), &seg.name)
            }
        };
        node?;
    }
    node
}

/// The kind of the leaf `leaf` under the list `list_path`; `None` when it is not a leaf of the model.
fn leaf_kind(context: &YangContext, list_path: &str, leaf: &str) -> Option<LeafKind> {
    let mut segs = parse_path(list_path).ok()?;
    segs.push(Seg {
        module: None,
        name: leaf.to_owned(),
        predicate: None,
    });
    let node = schema_node(context, &segs)?;
    if !matches!(node.kind(), NodeKind::Leaf) {
        return None;
    }
    Some(match node.leaf_type().map(|t| t.kind()) {
        Some(
            TypeKind::Int8
            | TypeKind::Int16
            | TypeKind::Int32
            | TypeKind::Uint8
            | TypeKind::Uint16
            | TypeKind::Uint32,
        ) => LeafKind::Number,
        Some(TypeKind::Boolean) => LeafKind::Boolean,
        Some(TypeKind::Empty) => LeafKind::Empty,
        Some(TypeKind::Union) => LeafKind::Union,
        _ => LeafKind::Text,
    })
}

fn number_value(text: &str) -> Option<Value> {
    if let Ok(number) = text.parse::<i64>() {
        Some(Value::from(number))
    } else {
        text.parse::<u64>().ok().map(Value::from)
    }
}

/// The JSON form of a value read as text. A value that does not fit the form of its leaf stays a
/// string, so that the model check refuses it.
fn json_value(kind: LeafKind, text: &str) -> Value {
    let as_text = || Value::String(text.to_owned());
    match kind {
        LeafKind::Number | LeafKind::Union => number_value(text).unwrap_or_else(as_text),
        LeafKind::Boolean => match text {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => as_text(),
        },
        LeafKind::Empty if text.is_empty() => json!([null]),
        LeafKind::Empty | LeafKind::Text => as_text(),
    }
}

/// The text of a JSON scalar.
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Array(items) if items.len() == 1 && items.first().is_some_and(Value::is_null) => {
            Some(String::new())
        }
        _ => None,
    }
}

/// Merges `other` into `into` (objects member by member, arrays end to end).
fn merge_json(into: &mut Value, other: Value) {
    match (into, other) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, value) in b {
                match a.get_mut(&key) {
                    Some(slot) => merge_json(slot, value),
                    None => {
                        a.insert(key, value);
                    }
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => a.extend(b),
        (slot, value) => *slot = value,
    }
}

// ------------------------------------------------------------------ the mapping

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMapping {
    name: String,
    login: RawLogin,
    #[serde(default)]
    errors: Option<RawErrors>,
    resources: Vec<RawResource>,
    #[serde(default)]
    leaves: BTreeMap<String, RawLeaf>,
    #[serde(default)]
    autonomous: Vec<RawAutonomous>,
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default)]
    keepalive: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLogin {
    verb: String,
    user_param: String,
    password_param: String,
    #[serde(default)]
    logout: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawErrors {
    denied: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResource {
    path: String,
    key: String,
    retrieve: RawRetrieve,
    #[serde(default)]
    create: Option<RawEdit>,
    #[serde(default)]
    modify: Option<RawEdit>,
    #[serde(default)]
    delete: Option<RawEdit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRetrieve {
    verb: String,
    #[serde(default)]
    aid: String,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEdit {
    verb: String,
    #[serde(default)]
    aid: String,
    #[serde(default)]
    params: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLeaf {
    #[serde(default)]
    sensitive: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAutonomous {
    #[serde(rename = "match")]
    matcher: RawMatch,
    kind: String,
    #[serde(default)]
    severity_from: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    code: String,
}

#[derive(Debug)]
struct LoginSpec {
    verb: String,
    user_param: String,
    password_param: String,
    logout: Option<String>,
}

#[derive(Debug)]
struct EditSpec {
    verb: String,
    aid: Template,
    params: Vec<Template>,
}

#[derive(Debug)]
struct Resource {
    /// The path of the list, as written in the mapping.
    path: String,
    /// Local names of the steps of the path.
    names: Vec<String>,
    /// Names of the steps as they are written in JSON (module prefix when the module changes).
    qualified: Vec<String>,
    key: String,
    retrieve_verb: String,
    retrieve_aid: String,
    data_leaves: Vec<String>,
    create: Option<EditSpec>,
    modify: Option<EditSpec>,
    delete: Option<EditSpec>,
    sensitive: HashSet<String>,
}

impl Resource {
    fn value_of(&self, var: &str, key: &str, entry: &Entry) -> Option<String> {
        if var == self.key {
            Some(key.to_owned())
        } else {
            entry.get(var).cloned()
        }
    }
}

#[derive(Debug)]
struct AutoRule {
    code: rx::Regex,
    kind: NotificationKind,
    severity_from_class: bool,
}

#[derive(Debug)]
struct Mapping {
    name: String,
    login: LoginSpec,
    resources: Vec<Resource>,
    autonomous: Arc<Vec<AutoRule>>,
    ignore: Vec<rx::Regex>,
    keepalive_verb: String,
}

/// The step names of a resource path as they are written in JSON.
fn qualified_names(segs: &[Seg]) -> Vec<String> {
    let mut module: Option<&str> = None;
    segs.iter()
        .map(|seg| match seg.module.as_deref() {
            Some(m) if module != Some(m) => {
                module = Some(m);
                format!("{m}:{}", seg.name)
            }
            _ => seg.name.clone(),
        })
        .collect()
}

fn parse_data_spec(device: &str, text: &str) -> Result<Vec<String>, AdapterError> {
    let (_, leaves) = text.split_once(':').ok_or_else(|| {
        validation(
            device,
            "retrieve.data must look like `AID:leaf=,leaf=` (identifier label, then the leaves)",
        )
    })?;
    Ok(leaves
        .split(',')
        .map(|leaf| leaf.trim().trim_end_matches('=').trim().to_owned())
        .filter(|leaf| !leaf.is_empty())
        .collect())
}

/// The text of a mapping error, without control characters and bounded.
fn mapping_error(device: &str, what: &str) -> AdapterError {
    validation(
        device,
        &format!("mapping: {}", safe_text(what, &[], MAX_MESSAGE_CHARS)),
    )
}

fn compile_edit(
    device: &str,
    raw: RawEdit,
    allowed: &dyn Fn(&str) -> bool,
) -> Result<EditSpec, AdapterError> {
    check_verb(device, &raw.verb)?;
    let aid = Template::parse(&raw.aid, allowed).map_err(|m| mapping_error(device, &m))?;
    let params = raw
        .params
        .iter()
        .map(|p| Template::parse(p, allowed).map_err(|m| mapping_error(device, &m)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(EditSpec {
        verb: raw.verb,
        aid,
        params,
    })
}

fn compile_resource(
    device: &str,
    context: &YangContext,
    raw: RawResource,
) -> Result<Resource, AdapterError> {
    let segs = parse_path(&raw.path).map_err(|m| mapping_error(device, &m))?;
    if segs.iter().any(|s| s.predicate.is_some()) {
        return Err(mapping_error(
            device,
            &format!("resource path {} cannot hold a predicate", raw.path),
        ));
    }
    let is_list =
        schema_node(context, &segs).is_some_and(|node| matches!(node.kind(), NodeKind::List));
    if !is_list {
        return Err(mapping_error(
            device,
            &format!("resource path {} is not a list of the model", raw.path),
        ));
    }
    let known = |leaf: &str| leaf_kind(context, &raw.path, leaf).is_some();
    if !known(&raw.key) {
        return Err(mapping_error(
            device,
            &format!("key {} is not a leaf of {}", raw.key, raw.path),
        ));
    }
    check_verb(device, &raw.retrieve.verb)?;
    if raw.retrieve.aid.contains(['{', '}']) {
        return Err(mapping_error(
            device,
            "retrieve.aid cannot hold a placeholder",
        ));
    }
    let data_leaves = parse_data_spec(device, &raw.retrieve.data)?;
    if let Some(leaf) = data_leaves.iter().find(|leaf| !known(leaf)) {
        return Err(mapping_error(
            device,
            &format!("data leaf {leaf} is not a leaf of {}", raw.path),
        ));
    }
    let key = raw.key.clone();
    let for_edit = |var: &str| var == key || known(var);
    let for_modify = |var: &str| var == "param" || var == "value" || for_edit(var);
    let create = raw
        .create
        .map(|edit| compile_edit(device, edit, &for_edit))
        .transpose()?;
    let modify = raw
        .modify
        .map(|edit| compile_edit(device, edit, &for_modify))
        .transpose()?;
    let delete = raw
        .delete
        .map(|edit| compile_edit(device, edit, &for_edit))
        .transpose()?;
    Ok(Resource {
        names: segs.iter().map(|s| s.name.clone()).collect(),
        qualified: qualified_names(&segs),
        path: raw.path,
        key: raw.key,
        retrieve_verb: raw.retrieve.verb,
        retrieve_aid: raw.retrieve.aid,
        data_leaves,
        create,
        modify,
        delete,
        sensitive: HashSet::new(),
    })
}

fn compile_mapping(
    device: &str,
    text: &str,
    context: &YangContext,
) -> Result<Mapping, AdapterError> {
    let raw: RawMapping =
        yaml_serde::from_str(text).map_err(|e| mapping_error(device, &e.to_string()))?;
    if raw.name.is_empty() {
        return Err(mapping_error(device, "name is empty"));
    }
    check_verb(device, &raw.login.verb)?;
    if let Some(logout) = &raw.login.logout {
        check_verb(device, logout)?;
    }
    if raw.login.user_param.is_empty() || raw.login.password_param.is_empty() {
        return Err(mapping_error(
            device,
            "login.user_param and login.password_param are required",
        ));
    }
    if let Some(errors) = &raw.errors
        && errors.denied != "DENY"
    {
        return Err(mapping_error(device, "errors.denied must be DENY"));
    }
    let keepalive_verb = match &raw.keepalive {
        Some(verb) => {
            check_verb(device, verb)?;
            verb.clone()
        }
        None => DEFAULT_KEEPALIVE_VERB.to_owned(),
    };
    let mut resources = Vec::new();
    for resource in raw.resources {
        resources.push(compile_resource(device, context, resource)?);
    }
    for (path, leaf) in &raw.leaves {
        let segs = parse_path(path).map_err(|m| mapping_error(device, &m))?;
        let target = resources.iter_mut().find_map(|resource| {
            let (last, parent) = segs.split_last()?;
            let same = parent.len() == resource.names.len()
                && parent
                    .iter()
                    .zip(&resource.names)
                    .all(|(a, b)| &a.name == b);
            same.then_some((resource, last.name.clone()))
        });
        let Some((resource, name)) = target else {
            return Err(mapping_error(
                device,
                &format!("leaf path {path} is not under a declared resource"),
            ));
        };
        if leaf_kind(context, &resource.path, &name).is_none() {
            return Err(mapping_error(
                device,
                &format!("leaf path {path} is not a leaf of the model"),
            ));
        }
        if leaf.sensitive {
            resource.sensitive.insert(name);
        }
    }
    let mut autonomous = Vec::new();
    for rule in raw.autonomous {
        let kind = match rule.kind.as_str() {
            "ALARM" => NotificationKind::Alarm,
            "EVENT" => NotificationKind::Event,
            "CONFIG_CHANGE" => NotificationKind::ConfigChange,
            "STATE" => NotificationKind::State,
            other => {
                return Err(mapping_error(
                    device,
                    &format!("autonomous kind {other} is not known"),
                ));
            }
        };
        let severity_from_class = match rule.severity_from.as_deref() {
            None => false,
            Some("atag_class") => true,
            Some(other) => {
                return Err(mapping_error(
                    device,
                    &format!("severity_from {other} is not known"),
                ));
            }
        };
        let code = rx::Regex::new(&rule.matcher.code)
            .map_err(|_| mapping_error(device, "an autonomous match pattern is not valid"))?;
        autonomous.push(AutoRule {
            code,
            kind,
            severity_from_class,
        });
    }
    let ignore = raw
        .ignore
        .iter()
        .map(|pattern| {
            rx::Regex::new(pattern)
                .map_err(|_| mapping_error(device, "an ignore pattern is not valid"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Mapping {
        name: raw.name,
        login: LoginSpec {
            verb: raw.login.verb,
            user_param: raw.login.user_param,
            password_param: raw.login.password_param,
            logout: raw.login.logout,
        },
        resources,
        autonomous: Arc::new(autonomous),
        ignore,
        keepalive_verb,
    })
}

// ------------------------------------------------------------------ the configuration read from the device

/// The leaves of one entity, by YANG leaf name (the key is not among them).
type Entry = BTreeMap<String, String>;
/// The entities of every resource of the mapping: key to leaves.
type State = Vec<BTreeMap<String, Entry>>;

impl Mapping {
    /// Reads one data line `AID,leaf=value,...`; `None` for a line to ignore.
    fn parse_line(
        &self,
        device: &str,
        resource: &Resource,
        line: &str,
    ) -> Result<Option<(String, Entry)>, AdapterError> {
        if line.trim().is_empty() || self.ignore.iter().any(|pattern| pattern.is_match(line)) {
            return Ok(None);
        }
        let fields = split_unquoted(line, ',');
        let mut fields = fields.iter();
        let key = fields.next().map(|f| unquote(f)).unwrap_or_default();
        if key.is_empty() || key.contains('=') {
            return Err(AdapterError::InvalidData {
                reason: format!("device {device}: a data line has no identifier"),
            });
        }
        let mut entry = Entry::new();
        for field in fields {
            if let Some((name, value)) = field.split_once('=') {
                let name = name.trim();
                if resource.data_leaves.iter().any(|leaf| leaf == name) {
                    entry.insert(name.to_owned(), unquote(value));
                }
            }
        }
        Ok(Some((key, entry)))
    }

    /// The JSON document (RFC 7951) of the entities of `state`.
    fn document(&self, context: &YangContext, state: &State) -> Value {
        let mut document = Value::Object(Map::new());
        for (resource, entities) in self.resources.iter().zip(state) {
            if entities.is_empty() {
                continue;
            }
            let key_kind = leaf_kind(context, &resource.path, &resource.key);
            let items: Vec<Value> = entities
                .iter()
                .map(|(key, entry)| {
                    let mut object = Map::new();
                    object.insert(
                        resource.key.clone(),
                        json_value(key_kind.unwrap_or(LeafKind::Text), key),
                    );
                    for (leaf, text) in entry {
                        let kind =
                            leaf_kind(context, &resource.path, leaf).unwrap_or(LeafKind::Text);
                        object.insert(leaf.clone(), json_value(kind, text));
                    }
                    Value::Object(object)
                })
                .collect();
            let mut nested = Value::Array(items);
            for name in resource.qualified.iter().rev() {
                let mut wrapper = Map::new();
                wrapper.insert(name.clone(), nested);
                nested = Value::Object(wrapper);
            }
            merge_json(&mut document, nested);
        }
        document
    }

    /// The canonical text of `state` that the fingerprint hashes.
    fn canonical(&self, state: &State) -> String {
        let mut out = String::new();
        for (index, entities) in state.iter().enumerate() {
            out.push_str(&format!("R{index}\n"));
            for (key, entry) in entities {
                out.push_str(&format!("{}:{key}\n", key.len()));
                for (leaf, value) in entry {
                    out.push_str(&format!("{}:{leaf}={}:{value}\n", leaf.len(), value.len()));
                }
            }
        }
        out
    }
}

/// Where a changed path lands in the mapping.
enum Located {
    List {
        resource: usize,
    },
    Entry {
        resource: usize,
        key: String,
    },
    Leaf {
        resource: usize,
        key: String,
        leaf: String,
    },
}

impl Mapping {
    fn locate(&self, device: &str, segs: &[Seg]) -> Result<Located, AdapterError> {
        for (index, resource) in self.resources.iter().enumerate() {
            let depth = resource.names.len();
            if segs.len() < depth || segs.len() > depth + 1 {
                continue;
            }
            let names_match = segs
                .iter()
                .zip(&resource.names)
                .all(|(seg, name)| &seg.name == name);
            let containers_plain = segs
                .iter()
                .take(depth.saturating_sub(1))
                .all(|seg| seg.predicate.is_none());
            if !names_match || !containers_plain {
                continue;
            }
            let Some(list_seg) = segs.get(depth.saturating_sub(1)) else {
                continue;
            };
            let key_of = |seg: &Seg| -> Result<Option<String>, AdapterError> {
                match &seg.predicate {
                    None => Ok(None),
                    Some((name, value)) if *name == resource.key => Ok(Some(value.clone())),
                    Some(_) => Err(validation(device, "a path predicate is not the key")),
                }
            };
            let key = key_of(list_seg)?;
            return match (segs.get(depth), key) {
                (None, None) => Ok(Located::List { resource: index }),
                (None, Some(key)) => Ok(Located::Entry {
                    resource: index,
                    key,
                }),
                (Some(leaf), Some(key)) if leaf.predicate.is_none() => Ok(Located::Leaf {
                    resource: index,
                    key,
                    leaf: leaf.name.clone(),
                }),
                _ => Err(validation(device, "a path is not covered by the mapping")),
            };
        }
        Err(validation(device, "a path is not covered by the mapping"))
    }
}

// ------------------------------------------------------------------ commands and sessions

/// One TL1 input command, without its CTAG.
#[derive(Clone)]
struct Command {
    verb: String,
    aid: String,
    params: Vec<String>,
    sensitive: bool,
}

impl Command {
    fn plain(verb: &str, aid: &str) -> Command {
        Command {
            verb: verb.to_owned(),
            aid: aid.to_owned(),
            params: Vec::new(),
            sensitive: false,
        }
    }

    fn text(&self, tid: &str, ctag: &str) -> Result<String, Tl1CodecError> {
        encode_command(&self.verb, tid, &self.aid, ctag, &self.params)
    }
}

/// A planned command and the command that undoes it (when there is one).
#[derive(Clone)]
struct Step {
    command: Command,
    inverse: Option<Command>,
}

#[derive(Debug)]
enum ExecError {
    /// The session is closed, or closed during the command.
    Closed,
    /// No answer within the command timeout.
    Timeout,
    /// The device answered `DENY`.
    Denied { code: String, note: String },
    /// The device answered `PRTL` to a command that changes the device.
    Partial,
    /// The answer cannot be decoded.
    Protocol(String),
    /// The command cannot be encoded.
    Invalid(String),
}

struct Reply {
    lines: Vec<String>,
    partial: bool,
}

struct Pending {
    ctag: String,
    reply: oneshot::Sender<Result<Reply, ExecError>>,
    lines: Vec<String>,
}

struct SessionState {
    closed: bool,
    pending: Option<Pending>,
}

/// An open and logged-in TL1 session: a reader task decodes what the device sends, and the one
/// pending command (if any) receives its answer from it.
struct Session {
    out: mpsc::UnboundedSender<Vec<u8>>,
    state: Arc<Mutex<SessionState>>,
    reader: JoinHandle<()>,
    tid: String,
    timeout: Duration,
    ctags: Arc<AtomicU64>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl Session {
    fn is_closed(&self) -> bool {
        self.out.is_closed() || lock(&self.state).closed
    }

    async fn exec(&self, command: &Command, writing: bool) -> Result<Vec<String>, ExecError> {
        self.exec_within(command, writing, self.timeout).await
    }

    /// Sends `command` and waits for its answer. Only one command is in flight: the caller holds
    /// the slot of the device for the whole exchange.
    async fn exec_within(
        &self,
        command: &Command,
        writing: bool,
        timeout: Duration,
    ) -> Result<Vec<String>, ExecError> {
        // A CTAG is at most six digits long; only one command is in flight, so a wrap is harmless.
        let ctag = (1 + self.ctags.fetch_add(1, Ordering::Relaxed) % 999_999).to_string();
        let text = command
            .text(&self.tid, &ctag)
            .map_err(|e| ExecError::Invalid(e.to_string()))?;
        let (reply, answer) = oneshot::channel();
        {
            let mut state = lock(&self.state);
            if state.closed {
                return Err(ExecError::Closed);
            }
            state.pending = Some(Pending {
                ctag,
                reply,
                lines: Vec::new(),
            });
        }
        if self.out.send(text.into_bytes()).is_err() {
            lock(&self.state).pending = None;
            return Err(ExecError::Closed);
        }
        match tokio::time::timeout(timeout, answer).await {
            Ok(Ok(Ok(reply))) => {
                if reply.partial && writing {
                    Err(ExecError::Partial)
                } else {
                    Ok(reply.lines)
                }
            }
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => Err(ExecError::Closed),
            Err(_) => {
                lock(&self.state).pending = None;
                Err(ExecError::Timeout)
            }
        }
    }
}

/// Decodes what the device sends: answers go to the pending command, autonomous messages to the
/// notification sink. When the stream ends the session is closed and the pending command fails.
async fn read_loop(
    mut incoming: mpsc::Receiver<Vec<u8>>,
    state: Arc<Mutex<SessionState>>,
    sink: Arc<NotifySink>,
) {
    let mut decoder = Tl1Decoder::new();
    while let Some(chunk) = incoming.recv().await {
        match decoder.feed(&chunk) {
            Ok(messages) => {
                for message in messages {
                    dispatch(&state, &sink, message);
                }
            }
            Err(error) => {
                // The frame is lost: the command waiting for it can no longer be answered.
                let pending = lock(&state).pending.take();
                if let Some(pending) = pending {
                    let _ = pending
                        .reply
                        .send(Err(ExecError::Protocol(error.to_string())));
                }
                break;
            }
        }
    }
    let mut guard = lock(&state);
    guard.closed = true;
    guard.pending = None;
}

fn dispatch(state: &Mutex<SessionState>, sink: &NotifySink, message: Tl1Message) {
    match message {
        Tl1Message::Response {
            ctag,
            code,
            error_code,
            lines,
            terminator,
            ..
        } => {
            let mut guard = lock(state);
            let Some(pending) = guard.pending.as_mut().filter(|p| p.ctag == ctag) else {
                tracing::debug!("TL1 answer without a waiting command ignored");
                return;
            };
            if code == Tl1CompletionCode::InProgress {
                return;
            }
            pending.lines.extend(lines);
            if terminator == '>' {
                return;
            }
            let Some(pending) = guard.pending.take() else {
                return;
            };
            let result = match code {
                Tl1CompletionCode::Denied => Err(ExecError::Denied {
                    code: error_code.unwrap_or_default(),
                    note: pending.lines.join(" "),
                }),
                Tl1CompletionCode::Partial => Ok(Reply {
                    lines: pending.lines,
                    partial: true,
                }),
                _ => Ok(Reply {
                    lines: pending.lines,
                    partial: false,
                }),
            };
            let _ = pending.reply.send(result);
        }
        Tl1Message::Autonomous {
            atag,
            severity,
            output_code,
            lines,
            ..
        } => sink.publish(&atag, severity, &output_code, &lines),
    }
}

// ------------------------------------------------------------------ notifications

struct Subscriber {
    sender: mpsc::Sender<Result<AdapterNotification, AdapterError>>,
    counter: Arc<AtomicU64>,
}

/// Turns the autonomous messages of one device into notifications, through the declared rules.
struct NotifySink {
    device: String,
    rules: Arc<Vec<AutoRule>>,
    subscribers: Mutex<Vec<Subscriber>>,
}

impl NotifySink {
    fn subscribe(
        &self,
        sender: mpsc::Sender<Result<AdapterNotification, AdapterError>>,
        counter: Arc<AtomicU64>,
    ) {
        lock(&self.subscribers).push(Subscriber { sender, counter });
    }

    fn publish(&self, atag: &str, class: Tl1Severity, code: &str, lines: &[String]) {
        let Some(rule) = self.rules.iter().find(|rule| rule.code.is_match(code)) else {
            tracing::debug!(device = %self.device, "autonomous message without a rule ignored");
            return;
        };
        let severity = if rule.severity_from_class {
            match class {
                Tl1Severity::Critical => NotificationSeverity::Critical,
                Tl1Severity::Major => NotificationSeverity::Major,
                Tl1Severity::Minor => NotificationSeverity::Minor,
                Tl1Severity::Autonomous => NotificationSeverity::Indeterminate,
            }
        } else {
            NotificationSeverity::Indeterminate
        };
        let clean: Vec<String> = lines
            .iter()
            .map(|line| safe_text(line, &[], MAX_NATIVE_TEXT_CHARS))
            .collect();
        let native_text = safe_text(
            &format!("{code} {atag}: {}", clean.join("; ")),
            &[],
            MAX_NATIVE_TEXT_CHARS,
        );
        let payload_json = json!({
            "output_code": safe_text(code, &[], MAX_NATIVE_TEXT_CHARS),
            "atag": safe_text(atag, &[], MAX_ARGUMENT_CHARS),
            "lines": clean,
        })
        .to_string();
        let time_ms = now_ms();
        let mut subscribers = lock(&self.subscribers);
        subscribers.retain(|subscriber| {
            let item = AdapterNotification {
                device: self.device.clone(),
                sequence: subscriber.counter.fetch_add(1, Ordering::SeqCst) + 1,
                time_ms,
                kind: rule.kind,
                severity,
                payload_json: payload_json.clone(),
                native_text: native_text.clone(),
            };
            match subscriber.sender.try_send(Ok(item)) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::warn!(device = %self.device, "notification dropped: the stream is full");
                    true
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        });
    }
}

// ------------------------------------------------------------------ transports

/// Everything needed to open a session. The secrets stay in memory only.
struct Link {
    device: String,
    host: String,
    port: u16,
    wire: Wire,
    user: String,
    password: String,
    fingerprint: Option<String>,
}

/// The two ends of a byte stream to the device.
struct Transport {
    out: mpsc::UnboundedSender<Vec<u8>>,
    incoming: mpsc::Receiver<Vec<u8>>,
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

async fn open_tcp(link: &Link) -> Result<Transport, AdapterError> {
    let device = link.device.as_str();
    let socket = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect((link.host.as_str(), link.port)),
    )
    .await
    {
        Ok(Ok(socket)) => socket,
        Ok(Err(_)) => return Err(unreachable_error(device, "the TCP connection failed")),
        Err(_) => {
            return Err(AdapterError::Timeout {
                operation: "connect".to_owned(),
                duration: CONNECT_TIMEOUT,
                effect: AdapterEffect::Unchanged,
            });
        }
    };
    if socket.set_nodelay(true).is_err() {
        tracing::debug!(device = %device, "TCP_NODELAY not applied");
    }
    let (mut reader, mut writer) = socket.into_split();
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(INCOMING_QUEUE);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 8192];
        loop {
            tokio::select! {
                read = reader.read(&mut buffer) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let chunk = buffer.get(..n).unwrap_or_default().to_vec();
                        if in_tx.send(chunk).await.is_err() {
                            break;
                        }
                    }
                },
                () = in_tx.closed() => break,
            }
        }
    });
    tokio::spawn(async move {
        while let Some(bytes) = out_rx.recv().await {
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });
    Ok(Transport {
        out: out_tx,
        incoming: in_rx,
    })
}

async fn ssh_steps(link: &Link, expected: String) -> Result<Transport, AdapterError> {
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
        .authenticate_password(link.user.clone(), link.password.clone())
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
        .request_shell(true)
        .await
        .map_err(|_| unreachable_error(device, "the shell request failed"))?;
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(INCOMING_QUEUE);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => break,
            Some(ChannelMsg::Failure) => {
                return Err(unreachable_error(device, "the shell was refused"));
            }
            Some(ChannelMsg::Data { data }) => {
                let _ = in_tx.try_send(data.to_vec());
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
                        if in_tx.send(data.to_vec()).await.is_err() {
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
    Ok(Transport {
        out: out_tx,
        incoming: in_rx,
    })
}

async fn open_ssh(link: &Link) -> Result<Transport, AdapterError> {
    let Some(expected) = link.fingerprint.clone() else {
        return Err(AdapterError::InvalidSettings {
            package: PACKAGE.to_owned(),
            field: "host_fingerprint".to_owned(),
            reason: "the SSH host key fingerprint is required".to_owned(),
        });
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

// ------------------------------------------------------------------ the device

struct Prepared {
    seq: u64,
    token: String,
    steps: Vec<Step>,
}

struct RevertRecord {
    seq: u64,
    /// Inverse commands still to send, in the order to send them.
    remaining: Vec<Command>,
    /// Some step had no inverse: the revert cannot be complete.
    incomplete: bool,
    done: bool,
}

#[derive(Default)]
struct Book {
    counter: u64,
    prepared: HashMap<String, Prepared>,
    reverts: HashMap<String, RevertRecord>,
}

impl Book {
    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }
}

/// Why a command could not be run on a session.
enum SendError {
    Open(AdapterError),
    Exec(ExecError),
}

struct Device {
    name: String,
    mapping: Arc<Mapping>,
    context: Arc<YangContext>,
    link: Link,
    tid: String,
    command_timeout: Duration,
    actions: BTreeMap<String, ActionSpec>,
    sink: Arc<NotifySink>,
    ctags: Arc<AtomicU64>,
    secrets: Vec<String>,
    slot: tokio::sync::Mutex<Option<Session>>,
    book: Mutex<Book>,
    keepalive: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Device {
    fn drop(&mut self) {
        if let Some(handle) = lock(&self.keepalive).take() {
            handle.abort();
        }
    }
}

impl Device {
    fn scrub(&self, text: &str) -> String {
        safe_text(text, &self.secrets, MAX_MESSAGE_CHARS)
    }

    /// Opens a transport, starts the reader and logs in.
    async fn open_session(&self) -> Result<Session, AdapterError> {
        let device = self.name.as_str();
        let transport = match self.link.wire {
            Wire::Ssh => open_ssh(&self.link).await?,
            Wire::Tcp => open_tcp(&self.link).await?,
        };
        let state = Arc::new(Mutex::new(SessionState {
            closed: false,
            pending: None,
        }));
        let reader = tokio::spawn(read_loop(
            transport.incoming,
            Arc::clone(&state),
            Arc::clone(&self.sink),
        ));
        let session = Session {
            out: transport.out,
            state,
            reader,
            tid: self.tid.clone(),
            timeout: self.command_timeout,
            ctags: Arc::clone(&self.ctags),
        };
        let login = Command {
            verb: self.mapping.login.verb.clone(),
            aid: self.link.user.clone(),
            params: vec![self.link.password.clone()],
            sensitive: true,
        };
        match session.exec(&login, false).await {
            Ok(_) => {
                tracing::debug!(device = %device, "TL1 session opened");
                Ok(session)
            }
            Err(ExecError::Denied { code, .. }) => Err(auth_failed(
                device,
                &format!("the login was denied ({})", self.scrub(&code)),
            )),
            Err(ExecError::Timeout) => Err(AdapterError::Timeout {
                operation: "login".to_owned(),
                duration: self.command_timeout,
                effect: AdapterEffect::Unchanged,
            }),
            Err(ExecError::Invalid(_)) => Err(auth_failed(
                device,
                "the credentials cannot be written in a TL1 command",
            )),
            Err(_) => Err(unreachable_error(
                device,
                "the session closed during the login",
            )),
        }
    }

    /// The session of the device: the open one, or a new one when it is closed or missing.
    async fn session<'g>(
        &self,
        slot: &'g mut Option<Session>,
    ) -> Result<&'g Session, AdapterError> {
        if slot.as_ref().is_some_and(Session::is_closed) {
            *slot = None;
        }
        if slot.is_none() {
            *slot = Some(self.open_session().await?);
        }
        slot.as_ref()
            .ok_or_else(|| internal("no TL1 session", AdapterEffect::Unchanged))
    }

    /// Runs `command`; the session is dropped after any failure other than a `DENY`, because its
    /// state is then unknown.
    async fn send_raw(
        &self,
        slot: &mut Option<Session>,
        command: &Command,
        writing: bool,
    ) -> Result<Vec<String>, SendError> {
        let session = self.session(slot).await.map_err(SendError::Open)?;
        match session.exec(command, writing).await {
            Ok(lines) => Ok(lines),
            Err(error) => {
                if !matches!(error, ExecError::Denied { .. } | ExecError::Invalid(_)) {
                    *slot = None;
                }
                Err(SendError::Exec(error))
            }
        }
    }

    fn map_exec(
        &self,
        error: ExecError,
        verb: &str,
        writing: bool,
        denied_effect: AdapterEffect,
    ) -> AdapterError {
        let unknown = if writing {
            AdapterEffect::Uncertain
        } else {
            AdapterEffect::Unchanged
        };
        match error {
            ExecError::Denied { code, note } => {
                let note = safe_text(&note, &self.secrets, MAX_NOTE_CHARS);
                let text = if note.is_empty() {
                    format!("{verb} denied: {}", self.scrub(&code))
                } else {
                    format!("{verb} denied: {} ({note})", self.scrub(&code))
                };
                AdapterError::RejectedByDevice {
                    device: self.name.clone(),
                    message: self.scrub(&text),
                    effect: denied_effect,
                }
            }
            ExecError::Partial => AdapterError::RejectedByDevice {
                device: self.name.clone(),
                message: format!("{verb} was only partly completed"),
                effect: AdapterEffect::Uncertain,
            },
            ExecError::Timeout => AdapterError::Timeout {
                operation: verb.to_owned(),
                duration: self.command_timeout,
                effect: unknown,
            },
            ExecError::Closed if writing => AdapterError::Unavailable {
                reason: format!("the session closed during {verb}"),
                effect: AdapterEffect::Uncertain,
            },
            ExecError::Closed => {
                unreachable_error(&self.name, &format!("the session closed during {verb}"))
            }
            ExecError::Protocol(reason) => AdapterError::ProtocolViolation {
                reason: self.scrub(&reason),
                effect: unknown,
            },
            ExecError::Invalid(reason) => validation(&self.name, &self.scrub(&reason)),
        }
    }

    async fn send(
        &self,
        slot: &mut Option<Session>,
        command: &Command,
        writing: bool,
        denied_effect: AdapterEffect,
    ) -> Result<Vec<String>, AdapterError> {
        self.send_raw(slot, command, writing)
            .await
            .map_err(|error| match error {
                SendError::Open(error) => error,
                SendError::Exec(error) => {
                    self.map_exec(error, &command.verb, writing, denied_effect)
                }
            })
    }

    /// Reads every resource of the mapping from the device.
    async fn read_state(&self, slot: &mut Option<Session>) -> Result<State, AdapterError> {
        let mut state: State = Vec::new();
        for resource in &self.mapping.resources {
            let command = Command::plain(&resource.retrieve_verb, &resource.retrieve_aid);
            let lines = self
                .send(slot, &command, false, AdapterEffect::Unchanged)
                .await?;
            let mut entities = BTreeMap::new();
            for line in &lines {
                if let Some((key, entry)) = self.mapping.parse_line(&self.name, resource, line)? {
                    entities.insert(key, entry);
                }
            }
            state.push(entities);
        }
        Ok(state)
    }

    /// Checks the entities of `state` against the model.
    fn check_model(&self, state: &State) -> Result<String, AdapterError> {
        let document = self.mapping.document(&self.context, state);
        let tree = decoder_json(
            &self.context,
            document.to_string().as_bytes(),
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .map_err(|_| AdapterError::InvalidData {
            reason: format!("device {}: the data does not fit the model", self.name),
        })?;
        Ok(encoder_json(&tree, &JsonEncodingOptions::default()))
    }

    /// Sends the inverse commands of `applied` in reverse order; `true` when all were undone.
    async fn rollback(&self, slot: &mut Option<Session>, applied: &[Option<Command>]) -> bool {
        let mut complete = true;
        for inverse in applied.iter().rev() {
            let Some(command) = inverse else {
                complete = false;
                continue;
            };
            if self.send_raw(slot, command, true).await.is_err() {
                complete = false;
            }
        }
        complete
    }

    /// Sends a command while the session is idle, so that a dead session is noticed.
    async fn keepalive_once(&self) {
        let Ok(mut guard) = self.slot.try_lock() else {
            return;
        };
        let Some(session) = guard.as_ref() else {
            return;
        };
        if session.is_closed() {
            *guard = None;
            return;
        }
        let command = Command::plain(&self.mapping.keepalive_verb, "");
        match session.exec(&command, false).await {
            Ok(_) | Err(ExecError::Denied { .. }) => {}
            Err(_) => *guard = None,
        }
    }

    /// Logs out and drops the session.
    async fn shutdown(&self) {
        if let Some(handle) = lock(&self.keepalive).take() {
            handle.abort();
        }
        let mut guard = self.slot.lock().await;
        if let Some(session) = guard.take()
            && !session.is_closed()
            && let Some(verb) = &self.mapping.login.logout
        {
            let command = Command::plain(verb, &self.link.user);
            let _ = session.exec_within(&command, false, LOGOUT_TIMEOUT).await;
        }
    }
}

// ------------------------------------------------------------------ plans

fn changed_data_error(device: &str) -> AdapterError {
    validation(device, "a change value does not fit the model")
}

struct Planner<'a> {
    device: &'a Device,
    state: State,
    steps: Vec<Step>,
    warnings: Vec<String>,
    touched: BTreeSet<(usize, String)>,
}

impl Planner<'_> {
    fn mapping(&self) -> &Mapping {
        &self.device.mapping
    }

    fn fail(&self, message: &str) -> AdapterError {
        validation(&self.device.name, message)
    }

    fn render_aid(
        &self,
        resource: &Resource,
        spec: &EditSpec,
        key: &str,
        entry: &Entry,
    ) -> Result<String, AdapterError> {
        spec.aid
            .render(&|var| resource.value_of(var, key, entry))
            .ok_or_else(|| self.fail("a command identifier has no value"))
    }

    /// The parameters of `spec`; a parameter whose placeholders lack a value is left out.
    fn render_params(
        &self,
        resource: &Resource,
        spec: &EditSpec,
        key: &str,
        entry: &Entry,
        modified: Option<(&str, &str)>,
    ) -> (Vec<String>, bool) {
        let mut params = Vec::new();
        let mut sensitive = false;
        for template in &spec.params {
            let lookup = |var: &str| match (modified, var) {
                (Some((leaf, _)), "param") => Some(leaf.to_owned()),
                (Some((_, value)), "value") => Some(value.to_owned()),
                _ => resource.value_of(var, key, entry),
            };
            if let Some(text) = template.render(&lookup) {
                let masked = template.vars().any(|var| match (modified, var) {
                    (Some((leaf, _)), "value") => resource.sensitive.contains(leaf),
                    (_, var) => resource.sensitive.contains(var),
                });
                sensitive |= masked;
                params.push(text);
            }
        }
        (params, sensitive)
    }

    fn command(
        &self,
        resource: &Resource,
        spec: &EditSpec,
        key: &str,
        entry: &Entry,
        modified: Option<(&str, &str)>,
    ) -> Result<Command, AdapterError> {
        let (params, sensitive) = self.render_params(resource, spec, key, entry, modified);
        Ok(Command {
            verb: spec.verb.clone(),
            aid: self.render_aid(resource, spec, key, entry)?,
            params,
            sensitive,
        })
    }

    fn create(&mut self, index: usize, key: &str, entry: Entry) -> Result<(), AdapterError> {
        let mapping = Arc::clone(&self.device.mapping);
        let Some(resource) = mapping.resources.get(index) else {
            return Err(self.fail("unknown resource"));
        };
        let Some(spec) = &resource.create else {
            return Err(self.fail("the mapping declares no create command for this list"));
        };
        let command = self.command(resource, spec, key, &entry, None)?;
        let inverse = match &resource.delete {
            Some(delete) => Some(self.command(resource, delete, key, &entry, None)?),
            None => {
                self.warnings
                    .push("a created entity cannot be undone: no delete command".to_owned());
                None
            }
        };
        self.steps.push(Step { command, inverse });
        if let Some(entities) = self.state.get_mut(index) {
            entities.insert(key.to_owned(), entry);
        }
        self.touched.insert((index, key.to_owned()));
        Ok(())
    }

    fn modify(
        &mut self,
        index: usize,
        key: &str,
        leaf: &str,
        value: &str,
    ) -> Result<(), AdapterError> {
        let mapping = Arc::clone(&self.device.mapping);
        let Some(resource) = mapping.resources.get(index) else {
            return Err(self.fail("unknown resource"));
        };
        if leaf == resource.key {
            return Err(self.fail("the key of an entity cannot be changed"));
        }
        let Some(spec) = &resource.modify else {
            return Err(self.fail("the mapping declares no modify command for this list"));
        };
        let Some(entry) = self.state.get(index).and_then(|e| e.get(key)).cloned() else {
            return Err(self.fail("a modified entity does not exist"));
        };
        let old = entry.get(leaf).cloned();
        if old.as_deref() == Some(value) {
            return Ok(());
        }
        let command = self.command(resource, spec, key, &entry, Some((leaf, value)))?;
        let inverse = match &old {
            Some(old) => Some(self.command(resource, spec, key, &entry, Some((leaf, old)))?),
            None => {
                self.warnings
                    .push("a leaf that was not set cannot be unset again".to_owned());
                None
            }
        };
        self.steps.push(Step { command, inverse });
        if let Some(stored) = self
            .state
            .get_mut(index)
            .and_then(|entities| entities.get_mut(key))
        {
            stored.insert(leaf.to_owned(), value.to_owned());
        }
        self.touched.insert((index, key.to_owned()));
        Ok(())
    }

    fn delete(&mut self, index: usize, key: &str) -> Result<(), AdapterError> {
        let mapping = Arc::clone(&self.device.mapping);
        let Some(resource) = mapping.resources.get(index) else {
            return Err(self.fail("unknown resource"));
        };
        let Some(spec) = &resource.delete else {
            return Err(self.fail("the mapping declares no delete command for this list"));
        };
        let Some(entry) = self.state.get(index).and_then(|e| e.get(key)).cloned() else {
            return Err(self.fail("a deleted entity does not exist"));
        };
        let command = self.command(resource, spec, key, &entry, None)?;
        let inverse = match &resource.create {
            Some(create) => Some(self.command(resource, create, key, &entry, None)?),
            None => {
                self.warnings
                    .push("a deleted entity cannot be undone: no create command".to_owned());
                None
            }
        };
        self.steps.push(Step { command, inverse });
        if let Some(entities) = self.state.get_mut(index) {
            entities.remove(key);
        }
        self.touched.remove(&(index, key.to_owned()));
        Ok(())
    }

    /// The leaves of an RFC 7951 entry object, and the key it holds (if any).
    fn entry_of(
        &self,
        index: usize,
        value: &Value,
    ) -> Result<(Option<String>, Entry), AdapterError> {
        let Value::Object(members) = value else {
            return Err(self.fail("an entity value must be an object"));
        };
        let mapping = self.mapping();
        let Some(resource) = mapping.resources.get(index) else {
            return Err(self.fail("unknown resource"));
        };
        let mut key = None;
        let mut entry = Entry::new();
        for (name, member) in members {
            let leaf = name.rsplit(':').next().unwrap_or(name);
            if leaf_kind(&self.device.context, &resource.path, leaf).is_none() {
                return Err(self.fail(&format!(
                    "{} is not a leaf of the model",
                    safe_text(leaf, &[], MAX_ARGUMENT_CHARS)
                )));
            }
            let Some(text) = scalar_text(member) else {
                return Err(self.fail(&format!(
                    "the value of {} is not a scalar",
                    safe_text(leaf, &[], MAX_ARGUMENT_CHARS)
                )));
            };
            if leaf == resource.key {
                key = Some(text);
            } else {
                entry.insert(leaf.to_owned(), text);
            }
        }
        Ok((key, entry))
    }

    /// Sets every leaf of `entry` on the existing entity `key`.
    fn set_leaves(
        &mut self,
        index: usize,
        key: &str,
        entry: &Entry,
        replace: bool,
    ) -> Result<(), AdapterError> {
        for (leaf, value) in entry {
            self.modify(index, key, leaf, value)?;
        }
        if replace {
            let missing = self
                .state
                .get(index)
                .and_then(|e| e.get(key))
                .is_some_and(|current| current.keys().any(|leaf| !entry.contains_key(leaf)));
            if missing {
                self.warnings
                    .push("leaves that are not in a replacement are left as they are".to_owned());
            }
        }
        Ok(())
    }

    fn exists(&self, index: usize, key: &str) -> bool {
        self.state
            .get(index)
            .is_some_and(|entities| entities.contains_key(key))
    }

    /// One entity written at the path of the entity (create, merge or replace).
    fn write_entity(
        &mut self,
        index: usize,
        key: &str,
        entry: Entry,
        op: ChangeOp,
    ) -> Result<(), AdapterError> {
        if self.exists(index, key) {
            if op == ChangeOp::Create {
                return Err(self.fail("a created entity already exists"));
            }
            self.set_leaves(index, key, &entry, op == ChangeOp::Replace)
        } else {
            self.create(index, key, entry)
        }
    }

    fn apply(&mut self, change: &Change) -> Result<(), AdapterError> {
        let device = self.device.name.clone();
        let segs = parse_path(&change.path).map_err(|m| validation(&device, &m))?;
        let located = self.mapping().locate(&device, &segs)?;
        let value = || -> Result<Value, AdapterError> {
            serde_json::from_str(&change.value_json)
                .map_err(|_| validation(&device, "a change value is not valid JSON"))
        };
        match located {
            Located::Entry { resource, key } => match change.op {
                ChangeOp::Create | ChangeOp::Merge | ChangeOp::Replace => {
                    let (held, entry) = self.entry_of(resource, &value()?)?;
                    if held.is_some_and(|held| held != key) {
                        return Err(self.fail("the key of a value differs from the path"));
                    }
                    self.write_entity(resource, &key, entry, change.op)
                }
                ChangeOp::Delete => self.delete(resource, &key),
                ChangeOp::Remove => {
                    if self.exists(resource, &key) {
                        self.delete(resource, &key)
                    } else {
                        Ok(())
                    }
                }
            },
            Located::Leaf {
                resource,
                key,
                leaf,
            } => match change.op {
                ChangeOp::Create | ChangeOp::Merge | ChangeOp::Replace => {
                    let value = value()?;
                    let Some(text) = scalar_text(&value) else {
                        return Err(self.fail("a leaf value must be a scalar"));
                    };
                    let known =
                        self.mapping().resources.get(resource).is_some_and(|r| {
                            leaf_kind(&self.device.context, &r.path, &leaf).is_some()
                        });
                    if !known {
                        return Err(self.fail("a changed leaf is not in the model"));
                    }
                    self.modify(resource, &key, &leaf, &text)
                }
                ChangeOp::Delete | ChangeOp::Remove => {
                    Err(self.fail("TL1 cannot unset a leaf of an entity"))
                }
            },
            Located::List { resource } => match change.op {
                ChangeOp::Create | ChangeOp::Merge | ChangeOp::Replace => {
                    let value = value()?;
                    let Value::Array(items) = value else {
                        return Err(self.fail("a list value must be an array"));
                    };
                    let mut kept = BTreeSet::new();
                    for item in &items {
                        let (held, entry) = self.entry_of(resource, item)?;
                        let Some(key) = held else {
                            return Err(self.fail("a list entry has no key"));
                        };
                        kept.insert(key.clone());
                        self.write_entity(resource, &key, entry, change.op)?;
                    }
                    if change.op == ChangeOp::Replace {
                        let stale: Vec<String> = self
                            .state
                            .get(resource)
                            .map(|e| e.keys().filter(|k| !kept.contains(*k)).cloned().collect())
                            .unwrap_or_default();
                        for key in stale {
                            self.delete(resource, &key)?;
                        }
                    }
                    Ok(())
                }
                ChangeOp::Delete | ChangeOp::Remove => {
                    let all: Vec<String> = self
                        .state
                        .get(resource)
                        .map(|e| e.keys().cloned().collect())
                        .unwrap_or_default();
                    for key in all {
                        self.delete(resource, &key)?;
                    }
                    Ok(())
                }
            },
        }
    }
}

fn plan_text(device: &str, tid: &str, command: &Command) -> Result<String, AdapterError> {
    command
        .text(tid, "")
        .map_err(|e| validation(device, &e.to_string()))
}

// ------------------------------------------------------------------ the backend

/// Built-in [`AdapterBackend`] speaking TL1 over TCP or SSH (`russh`) with declarative
/// YANG-to-TL1 mappings and inverse commands rollback.
pub struct Tl1Backend {
    devices: Mutex<HashMap<String, Arc<Device>>>,
}

impl Tl1Backend {
    /// Creates a new built-in TL1 backend instance.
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
    ) -> Result<Arc<Device>, AdapterError> {
        let name = target.device.as_str();
        let settings = parse_settings(target)?;
        let yaml = read_text(name, &settings.mapping_file, "mapping_file").await?;
        let context = load_model(name, &settings.yang_dir).await?;
        let mapping = compile_mapping(name, &yaml, &context)?;
        let user = if mapping.login.user_param == "username" {
            credentials.username().to_owned()
        } else {
            secret_text(credentials, &mapping.login.user_param)
                .ok_or_else(|| auth_failed(name, "missing credential for the user name"))?
        };
        let password = secret_text(credentials, &mapping.login.password_param)
            .ok_or_else(|| auth_failed(name, "missing credential for the password"))?;
        let mapping = Arc::new(mapping);
        let sink = Arc::new(NotifySink {
            device: name.to_owned(),
            rules: Arc::clone(&mapping.autonomous),
            subscribers: Mutex::new(Vec::new()),
        });
        let device = Arc::new(Device {
            name: name.to_owned(),
            mapping,
            context,
            link: Link {
                device: name.to_owned(),
                host: target.address.clone(),
                port: target.port,
                wire: settings.wire,
                user,
                password: password.clone(),
                fingerprint: target.host_fingerprint.clone(),
            },
            tid: settings.tid,
            command_timeout: settings.command_timeout,
            actions: settings.actions,
            sink,
            ctags: Arc::new(AtomicU64::new(0)),
            secrets: vec![password],
            slot: tokio::sync::Mutex::new(None),
            book: Mutex::new(Book::default()),
            keepalive: Mutex::new(None),
        });
        {
            let mut guard = device.slot.lock().await;
            *guard = Some(device.open_session().await?);
        }
        if let Some(period) = settings.keepalive {
            let weak: Weak<Device> = Arc::downgrade(&device);
            let handle = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(period).await;
                    let Some(device) = weak.upgrade() else {
                        break;
                    };
                    device.keepalive_once().await;
                }
            });
            *lock(&device.keepalive) = Some(handle);
        }
        tracing::debug!(device = %name, adapter = %device.mapping.name, "TL1 device connected");
        Ok(device)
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
        let state = {
            let mut guard = device.slot.lock().await;
            device.read_state(&mut guard).await?
        };
        let document = device.mapping.document(&device.context, &state);
        let tree = decoder_json(
            &device.context,
            document.to_string().as_bytes(),
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .map_err(|_| AdapterError::InvalidData {
            reason: format!("device {name}: the data read does not fit the model"),
        })?;
        let tree = if paths.is_empty() {
            tree
        } else {
            tree.extract(&paths)
        };
        Ok(encoder_json(&tree, &JsonEncodingOptions::default()))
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
        let state = {
            let mut guard = device.slot.lock().await;
            device.read_state(&mut guard).await?
        };
        let mut planner = Planner {
            device: &device,
            state,
            steps: Vec::new(),
            warnings: Vec::new(),
            touched: BTreeSet::new(),
        };
        for change in ordered {
            planner.apply(change)?;
        }
        // The entities that will exist after the commands must fit the model.
        let mut after: State = vec![BTreeMap::new(); planner.state.len()];
        for (index, key) in &planner.touched {
            let found = planner.state.get(*index).and_then(|e| e.get(key));
            if let (Some(entry), Some(target)) = (found, after.get_mut(*index)) {
                target.insert(key.clone(), entry.clone());
            }
        }
        device
            .check_model(&after)
            .map_err(|_| changed_data_error(name))?;
        let mut display = Vec::with_capacity(planner.steps.len());
        for step in &planner.steps {
            display.push(NativeStep {
                text: plan_text(name, &device.tid, &step.command)?,
                sensitive: step.command.sensitive,
            });
        }
        let nothing = planner.steps.is_empty();
        let steps = planner.steps;
        let warnings = planner.warnings;
        let token = {
            let mut book = lock(&device.book);
            let seq = book.next();
            let token = format!("tl1-tx-{seq}");
            if !dry_run {
                evict(&mut book.prepared, |p| p.seq);
                book.prepared.insert(
                    transaction_id.to_owned(),
                    Prepared {
                        seq,
                        token: token.clone(),
                        steps,
                    },
                );
            }
            token
        };
        Ok(PreparedPlan {
            token,
            plan: display,
            nothing_to_do: nothing,
            warnings,
        })
    }

    async fn do_commit(
        &self,
        name: &str,
        transaction_id: &str,
        token: &str,
    ) -> Result<CommitOutcome, AdapterError> {
        let device = self.device(name)?;
        let steps = {
            let book = lock(&device.book);
            match book.prepared.get(transaction_id) {
                Some(p) if p.token == token => p.steps.clone(),
                _ => return Err(validation(name, "unknown or stale prepared transaction")),
            }
        };
        // The session is kept for the whole batch, so that no other command comes in between.
        let mut guard = device.slot.lock().await;
        let mut applied: Vec<Option<Command>> = Vec::new();
        let mut failure: Option<(AdapterError, bool)> = None;
        for step in &steps {
            match device.send_raw(&mut guard, &step.command, true).await {
                Ok(_) => applied.push(step.inverse.clone()),
                Err(SendError::Open(error)) => {
                    failure = Some((error, false));
                    break;
                }
                Err(SendError::Exec(error)) => {
                    // After a timeout or a cut the fate of this command is unknown.
                    let certain = matches!(error, ExecError::Denied { .. } | ExecError::Invalid(_));
                    failure = Some((
                        device.map_exec(error, &step.command.verb, true, AdapterEffect::Unchanged),
                        !certain,
                    ));
                    break;
                }
            }
        }
        lock(&device.book).prepared.remove(transaction_id);
        if let Some((error, uncertain)) = failure {
            let undone = device.rollback(&mut guard, &applied).await;
            let effect = if uncertain {
                AdapterEffect::Uncertain
            } else if undone {
                AdapterEffect::Unchanged
            } else {
                AdapterEffect::Modified
            };
            return Err(with_effect(error, effect));
        }
        let remaining: Vec<Option<Command>> = applied.into_iter().rev().collect();
        let incomplete = remaining.iter().any(Option::is_none);
        let count = steps.len();
        let revert_token = {
            let mut book = lock(&device.book);
            let seq = book.next();
            let revert_token = format!("tl1-rv-{seq}");
            evict(&mut book.reverts, |r| r.seq);
            book.reverts.insert(
                revert_token.clone(),
                RevertRecord {
                    seq,
                    remaining: remaining.into_iter().flatten().collect(),
                    incomplete,
                    done: count == 0,
                },
            );
            revert_token
        };
        Ok(CommitOutcome {
            revert_token,
            steps_applied: u32::try_from(count).unwrap_or(u32::MAX),
        })
    }

    async fn do_revert(&self, name: &str, revert_token: &str) -> Result<(), AdapterError> {
        let device = self.device(name)?;
        let commands = {
            let book = lock(&device.book);
            match book.reverts.get(revert_token) {
                None => {
                    return Err(AdapterError::RevertFailed {
                        device: name.to_owned(),
                        reason: "unknown revert token".to_owned(),
                        effect: AdapterEffect::Unchanged,
                    });
                }
                Some(record) if record.done => return Ok(()),
                Some(record) => (record.remaining.clone(), record.incomplete),
            }
        };
        let (commands, incomplete) = commands;
        let mut guard = device.slot.lock().await;
        for (sent, command) in commands.iter().enumerate() {
            if let Err(error) = device.send_raw(&mut guard, command, true).await {
                // Keep what was not sent, so that a later revert goes on from there.
                if let Some(record) = lock(&device.book).reverts.get_mut(revert_token) {
                    record.remaining = commands.iter().skip(sent).cloned().collect();
                }
                let reason = match error {
                    SendError::Open(error) => device.scrub(&error.to_string()),
                    SendError::Exec(error) => device.scrub(
                        &device
                            .map_exec(error, &command.verb, true, AdapterEffect::Modified)
                            .to_string(),
                    ),
                };
                return Err(AdapterError::RevertFailed {
                    device: name.to_owned(),
                    reason,
                    effect: AdapterEffect::Uncertain,
                });
            }
        }
        if let Some(record) = lock(&device.book).reverts.get_mut(revert_token) {
            record.remaining.clear();
            record.done = true;
        }
        if incomplete {
            return Err(AdapterError::RevertFailed {
                device: name.to_owned(),
                reason: "some commands of the transaction have no inverse".to_owned(),
                effect: AdapterEffect::Modified,
            });
        }
        Ok(())
    }

    async fn do_fingerprint(&self, name: &str) -> Result<FingerprintValue, AdapterError> {
        let device = self.device(name)?;
        let state = {
            let mut guard = device.slot.lock().await;
            device.read_state(&mut guard).await?
        };
        let digest = Sha256::digest(device.mapping.canonical(&state).as_bytes());
        Ok(FingerprintValue {
            kind: FingerprintKind::HashOfConfig,
            value: hex(&digest),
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
                .and_then(scalar_text)
                .ok_or_else(|| validation(name, "an action argument is missing or not a scalar"))?;
            if text.chars().count() > MAX_ARGUMENT_CHARS
                || !control_free(&text)
                || !regex.is_match(&text)
            {
                return Err(validation(name, "an action argument is refused"));
            }
            values.insert(input_name.as_str(), text);
        }
        let lookup = |var: &str| values.get(var).cloned();
        let unfilled = || validation(name, "the action command is not valid");
        let aid = spec.aid.render(&lookup).ok_or_else(unfilled)?;
        let params = spec
            .params
            .iter()
            .map(|template| template.render(&lookup).ok_or_else(unfilled))
            .collect::<Result<Vec<_>, _>>()?;
        let command = Command {
            verb: spec.verb.clone(),
            aid,
            params,
            sensitive: false,
        };
        // The encoding is checked before the session is touched.
        plan_text(name, &device.tid, &command)?;
        let lines = {
            let mut guard = device.slot.lock().await;
            device
                .send(&mut guard, &command, true, AdapterEffect::Uncertain)
                .await?
        };
        let mut result = Map::new();
        if let Some(pattern) = &spec.output {
            let found = lines
                .iter()
                .find_map(|line| pattern.captures(line.trim()))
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

    async fn do_notifications(
        &self,
        devices: &[String],
    ) -> Result<NotificationStream, AdapterError> {
        let targets: Vec<Arc<Device>> = if devices.is_empty() {
            lock(&self.devices).values().cloned().collect()
        } else {
            devices
                .iter()
                .map(|name| self.device(name))
                .collect::<Result<Vec<_>, _>>()?
        };
        let (sender, receiver) = mpsc::channel(NOTIFICATION_QUEUE);
        let counter = Arc::new(AtomicU64::new(0));
        for device in targets {
            device.sink.subscribe(sender.clone(), Arc::clone(&counter));
        }
        Ok(Box::pin(ReceiverStream::new(receiver)))
    }
}

/// The same error with another effect on the device.
fn with_effect(error: AdapterError, effect: AdapterEffect) -> AdapterError {
    match error {
        AdapterError::RejectedByDevice {
            device, message, ..
        } => AdapterError::RejectedByDevice {
            device,
            message,
            effect,
        },
        AdapterError::Timeout {
            operation,
            duration,
            ..
        } => AdapterError::Timeout {
            operation,
            duration,
            effect,
        },
        AdapterError::Unavailable { reason, .. } => AdapterError::Unavailable { reason, effect },
        AdapterError::ProtocolViolation { reason, .. } => {
            AdapterError::ProtocolViolation { reason, effect }
        }
        AdapterError::Internal { message, .. } => AdapterError::Internal { message, effect },
        other => other,
    }
}

impl AdapterBackend for Tl1Backend {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        Box::pin(async move {
            let (names, actions) = {
                let devices = lock(&self.devices);
                let mut names: Vec<String> =
                    devices.values().map(|d| d.mapping.name.clone()).collect();
                names.sort();
                names.dedup();
                (names, devices.values().any(|d| !d.actions.is_empty()))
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
                atomic_commit: false,
                rollback: RollbackStrategy::InverseCommands,
                fingerprint: FingerprintKind::HashOfConfig,
                fingerprint_cheap: false,
                notifications: true,
                state_data: false,
                actions,
                needs_full_config: false,
                max_changes_per_prepare: MAX_CHANGES,
                native_plan_language: "tl1".to_owned(),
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
            let previous = lock(&self.devices).insert(target.device.clone(), device);
            if let Some(previous) = previous {
                previous.shutdown().await;
            }
            Ok(())
        })
    }

    fn disconnect<'a>(&'a self, device: &'a str) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            let removed = lock(&self.devices).remove(device);
            if let Some(removed) = removed {
                removed.shutdown().await;
            }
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
        _device: &'a str,
        _paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move {
            Err(AdapterError::NotSupported {
                operation: "get_state".to_owned(),
            })
        })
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
        _transaction_id: &'a str,
        revert_token: &'a str,
    ) -> BackendFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move { self.do_revert(device, revert_token).await })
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
        devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        Box::pin(async move { self.do_notifications(devices).await })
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

/// Factory called by [`crate::builtin::create`] for `BuiltinKind::Tl1`.
pub fn create() -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    Ok(Arc::new(Tl1Backend::new()?))
}

// ------------------------------------------------------------------ minimal regular expressions

/// A small backtracking expression engine for the argument and output patterns of actions.
///
/// Supported: literals, `.`, classes (`[a-z]`, `[^x]`, `\d \w \s` and negations), `^ $`, groups
/// (`( )`, `(?: )`, `(?P<name> )`), alternation and the greedy repetitions `* + ? {n} {n,} {n,m}`.
/// The work is bounded (steps, pattern and text length): an expression that exhausts its budget
/// never matches.
mod rx {
    use std::cell::Cell;

    const MAX_PATTERN: usize = 512;
    const MAX_INPUT: usize = 1024;
    const MAX_REPEAT: u32 = 256;
    const MAX_DEPTH: usize = 16;
    const BUDGET: usize = 200_000;

    #[derive(Debug, Clone)]
    enum Item {
        Range(char, char),
        Digit(bool),
        Word(bool),
        Space(bool),
    }

    impl Item {
        fn matches(&self, c: char) -> bool {
            match *self {
                Item::Range(a, b) => a <= c && c <= b,
                Item::Digit(negated) => c.is_ascii_digit() != negated,
                Item::Word(negated) => (c.is_ascii_alphanumeric() || c == '_') != negated,
                Item::Space(negated) => c.is_whitespace() != negated,
            }
        }
    }

    #[derive(Debug, Clone)]
    enum Node {
        Char(char),
        Any,
        Class {
            negated: bool,
            items: Vec<Item>,
        },
        Start,
        End,
        Group {
            inner: Box<Node>,
            index: Option<usize>,
        },
        Concat(Vec<Node>),
        Alt(Vec<Node>),
        Repeat {
            inner: Box<Node>,
            min: u32,
            max: Option<u32>,
        },
    }

    /// A compiled expression.
    #[derive(Debug, Clone)]
    pub struct Regex {
        root: Node,
        names: Vec<(String, usize)>,
        groups: usize,
    }

    struct Parser {
        chars: Vec<char>,
        pos: usize,
        groups: usize,
        names: Vec<(String, usize)>,
        depth: usize,
    }

    impl Parser {
        fn peek(&self) -> Option<char> {
            self.chars.get(self.pos).copied()
        }

        fn next(&mut self) -> Option<char> {
            let c = self.peek();
            if c.is_some() {
                self.pos += 1;
            }
            c
        }

        fn eat(&mut self, c: char) -> bool {
            if self.peek() == Some(c) {
                self.pos += 1;
                true
            } else {
                false
            }
        }

        fn alternation(&mut self) -> Result<Node, String> {
            let mut branches = vec![self.concatenation()?];
            while self.eat('|') {
                branches.push(self.concatenation()?);
            }
            Ok(if branches.len() == 1 {
                branches.pop().unwrap_or(Node::Concat(Vec::new()))
            } else {
                Node::Alt(branches)
            })
        }

        fn concatenation(&mut self) -> Result<Node, String> {
            let mut nodes = Vec::new();
            while let Some(c) = self.peek() {
                if c == '|' || c == ')' {
                    break;
                }
                let atom = self.atom()?;
                nodes.push(self.quantified(atom)?);
            }
            Ok(Node::Concat(nodes))
        }

        fn number(&mut self) -> Option<u32> {
            let start = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            let text: String = self.chars.get(start..self.pos)?.iter().collect();
            text.parse().ok()
        }

        fn quantified(&mut self, atom: Node) -> Result<Node, String> {
            let (min, max) = match self.peek() {
                Some('*') => (0, None),
                Some('+') => (1, None),
                Some('?') => (0, Some(1)),
                Some('{') => {
                    self.pos += 1;
                    let min = self.number().ok_or("bad repetition")?;
                    let max = if self.eat(',') {
                        if self.peek() == Some('}') {
                            None
                        } else {
                            Some(self.number().ok_or("bad repetition")?)
                        }
                    } else {
                        Some(min)
                    };
                    if self.peek() != Some('}') {
                        return Err("bad repetition".to_owned());
                    }
                    if min > MAX_REPEAT || max.is_some_and(|m| m > MAX_REPEAT || m < min) {
                        return Err("repetition too large".to_owned());
                    }
                    (min, max)
                }
                _ => return Ok(atom),
            };
            self.pos += 1;
            if matches!(self.peek(), Some('?' | '+' | '*' | '{')) {
                return Err("unsupported repetition".to_owned());
            }
            Ok(Node::Repeat {
                inner: Box::new(atom),
                min,
                max,
            })
        }

        fn escape_item(&mut self) -> Result<Result<Item, char>, String> {
            let c = self.next().ok_or("dangling escape")?;
            Ok(match c {
                'd' => Ok(Item::Digit(false)),
                'D' => Ok(Item::Digit(true)),
                'w' => Ok(Item::Word(false)),
                'W' => Ok(Item::Word(true)),
                's' => Ok(Item::Space(false)),
                'S' => Ok(Item::Space(true)),
                'n' => Err('\n'),
                't' => Err('\t'),
                c if c.is_ascii_alphanumeric() => return Err("unsupported escape".to_owned()),
                c => Err(c),
            })
        }

        fn class(&mut self) -> Result<Node, String> {
            let negated = self.eat('^');
            let mut items = Vec::new();
            loop {
                let c = self.next().ok_or("unclosed class")?;
                if c == ']' && !items.is_empty() {
                    break;
                }
                let first = if c == '\\' {
                    match self.escape_item()? {
                        Ok(item) => {
                            items.push(item);
                            continue;
                        }
                        Err(literal) => literal,
                    }
                } else {
                    c
                };
                if self.peek() == Some('-')
                    && self.chars.get(self.pos + 1).is_some_and(|n| *n != ']')
                {
                    self.pos += 1;
                    let end = self.next().ok_or("unclosed class")?;
                    let end = if end == '\\' {
                        match self.escape_item()? {
                            Err(literal) => literal,
                            Ok(_) => return Err("bad range".to_owned()),
                        }
                    } else {
                        end
                    };
                    if end < first {
                        return Err("bad range".to_owned());
                    }
                    items.push(Item::Range(first, end));
                } else {
                    items.push(Item::Range(first, first));
                }
            }
            Ok(Node::Class { negated, items })
        }

        fn group(&mut self) -> Result<Node, String> {
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return Err("nesting too deep".to_owned());
            }
            let mut index = None;
            if self.eat('?') {
                if self.eat(':') {
                    // non capturing
                } else if self.eat('P') && self.eat('<') {
                    let mut name = String::new();
                    loop {
                        let c = self.next().ok_or("unclosed group name")?;
                        if c == '>' {
                            break;
                        }
                        if !(c.is_ascii_alphanumeric() || c == '_') {
                            return Err("bad group name".to_owned());
                        }
                        name.push(c);
                    }
                    if name.is_empty() {
                        return Err("bad group name".to_owned());
                    }
                    self.groups += 1;
                    self.names.push((name, self.groups));
                    index = Some(self.groups);
                } else {
                    return Err("unsupported group".to_owned());
                }
            } else {
                self.groups += 1;
                index = Some(self.groups);
            }
            let inner = self.alternation()?;
            if !self.eat(')') {
                return Err("unclosed group".to_owned());
            }
            self.depth -= 1;
            Ok(Node::Group {
                inner: Box::new(inner),
                index,
            })
        }

        fn atom(&mut self) -> Result<Node, String> {
            let c = self.next().ok_or("unexpected end")?;
            match c {
                '(' => self.group(),
                '[' => self.class(),
                '.' => Ok(Node::Any),
                '^' => Ok(Node::Start),
                '$' => Ok(Node::End),
                '*' | '+' | '?' | '{' => Err("nothing to repeat".to_owned()),
                '\\' => Ok(match self.escape_item()? {
                    Ok(item) => Node::Class {
                        negated: false,
                        items: vec![item],
                    },
                    Err(literal) => Node::Char(literal),
                }),
                c => Ok(Node::Char(c)),
            }
        }
    }

    type Caps = Vec<Option<(usize, usize)>>;

    struct Matcher<'a> {
        text: &'a [char],
        budget: Cell<usize>,
    }

    impl Matcher<'_> {
        fn tick(&self) -> bool {
            let left = self.budget.get();
            if left == 0 {
                return false;
            }
            self.budget.set(left - 1);
            true
        }

        fn step(
            &self,
            node: &Node,
            pos: usize,
            caps: &mut Caps,
            k: &mut dyn FnMut(usize, &mut Caps) -> bool,
        ) -> bool {
            if !self.tick() {
                return false;
            }
            match node {
                Node::Char(c) => self.text.get(pos) == Some(c) && k(pos + 1, caps),
                Node::Any => pos < self.text.len() && k(pos + 1, caps),
                Node::Class { negated, items } => {
                    self.text
                        .get(pos)
                        .is_some_and(|c| items.iter().any(|i| i.matches(*c)) != *negated)
                        && k(pos + 1, caps)
                }
                Node::Start => pos == 0 && k(pos, caps),
                Node::End => pos == self.text.len() && k(pos, caps),
                Node::Group { inner, index } => match index {
                    None => self.step(inner, pos, caps, k),
                    Some(i) => {
                        let i = *i;
                        self.step(inner, pos, caps, &mut |end, caps: &mut Caps| {
                            let old = caps.get(i).copied().flatten();
                            if let Some(slot) = caps.get_mut(i) {
                                *slot = Some((pos, end));
                            }
                            if k(end, caps) {
                                return true;
                            }
                            if let Some(slot) = caps.get_mut(i) {
                                *slot = old;
                            }
                            false
                        })
                    }
                },
                Node::Concat(nodes) => self.sequence(nodes, pos, caps, k),
                Node::Alt(branches) => {
                    for branch in branches {
                        if self.step(branch, pos, caps, k) {
                            return true;
                        }
                    }
                    false
                }
                Node::Repeat { inner, min, max } => {
                    self.repeat((inner, *min, *max), 0, pos, caps, k)
                }
            }
        }

        fn sequence(
            &self,
            nodes: &[Node],
            pos: usize,
            caps: &mut Caps,
            k: &mut dyn FnMut(usize, &mut Caps) -> bool,
        ) -> bool {
            match nodes.split_first() {
                None => k(pos, caps),
                Some((first, rest)) => self.step(first, pos, caps, &mut |p, caps: &mut Caps| {
                    self.sequence(rest, p, caps, k)
                }),
            }
        }

        fn repeat(
            &self,
            (inner, min, max): (&Node, u32, Option<u32>),
            count: u32,
            pos: usize,
            caps: &mut Caps,
            k: &mut dyn FnMut(usize, &mut Caps) -> bool,
        ) -> bool {
            if !self.tick() {
                return false;
            }
            if max.is_none_or(|m| count < m)
                && self.step(inner, pos, caps, &mut |p, caps: &mut Caps| {
                    if p == pos && count >= min {
                        return false;
                    }
                    self.repeat((inner, min, max), count + 1, p, caps, k)
                })
            {
                return true;
            }
            count >= min && k(pos, caps)
        }
    }

    impl Regex {
        /// Compiles `pattern`.
        pub fn new(pattern: &str) -> Result<Regex, String> {
            if pattern.chars().count() > MAX_PATTERN {
                return Err("expression too long".to_owned());
            }
            let mut parser = Parser {
                chars: pattern.chars().collect(),
                pos: 0,
                groups: 0,
                names: Vec::new(),
                depth: 0,
            };
            let root = parser.alternation()?;
            if parser.pos != parser.chars.len() {
                return Err("unbalanced parenthesis".to_owned());
            }
            Ok(Regex {
                root,
                names: parser.names,
                groups: parser.groups,
            })
        }

        /// Compiles `pattern` so that it has to match the whole text.
        pub fn whole(pattern: &str) -> Result<Regex, String> {
            Regex::new(&format!("^(?:{pattern})$"))
        }

        /// Searches `text`; returns the named groups that took part in the match.
        pub fn captures(&self, text: &str) -> Option<Vec<(String, String)>> {
            let chars: Vec<char> = text.chars().collect();
            if chars.len() > MAX_INPUT {
                return None;
            }
            let matcher = Matcher {
                text: &chars,
                budget: Cell::new(BUDGET),
            };
            for start in 0..=chars.len() {
                let mut caps: Caps = vec![None; self.groups + 1];
                let mut found = false;
                let matched =
                    matcher.step(&self.root, start, &mut caps, &mut |end, caps: &mut Caps| {
                        if let Some(slot) = caps.get_mut(0) {
                            *slot = Some((start, end));
                        }
                        found = true;
                        true
                    });
                if matched && found {
                    let named = self
                        .names
                        .iter()
                        .filter_map(|(name, index)| {
                            let (a, b) = caps.get(*index).copied().flatten()?;
                            Some((name.clone(), chars.get(a..b)?.iter().collect()))
                        })
                        .collect();
                    return Some(named);
                }
                if matcher.budget.get() == 0 {
                    return None;
                }
            }
            None
        }

        /// `true` when the expression matches somewhere in `text`.
        pub fn is_match(&self, text: &str) -> bool {
            self.captures(text).is_some()
        }
    }
}
