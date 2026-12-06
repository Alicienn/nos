//! Built-in RESTCONF adapter (`runtime.type: builtin`, `kind: restconf`).
//!
//! The adapter works without any YANG schema: configuration is read as raw RFC 7951 JSON
//! (`RestconfClient::get_raw`), changes are planned from the current device values, and every
//! write carries the `ETag` read at `prepare` time (`If-Match`), so a device that changed in the
//! meantime gives a conflict instead of a blind overwrite.
//!
//! - Server with YANG-patch (RFC 8072): all edits leave in one atomic request.
//! - Server without: one request per edit, in ascending `Change.order`; a failure undoes the
//!   requests already applied with inverse requests.
//! - `Revert` replays the inverse requests recorded at commit (the old values stay in memory only).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::netconf_transport::Secret;
use nos_connect::restconf_client::{
    RESTCONF_DEFAULT_TIMEOUT, RESTCONF_MAX_BODY_BYTES, RestconfAuth, RestconfClient,
    RestconfConfig, RestconfContentQuery, RestconfError, RestconfEvent, RestconfQuery, RestconfTls,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::backend::{
    AdapterBackend, AdapterNotification, BackendFuture, Capabilities, Change, ChangeOp,
    CommitOutcome, ConnectionTarget, FingerprintKind, FingerprintValue, NativeStep,
    NotificationKind, NotificationSeverity, NotificationStream, PingOutcome, PreparedPlan,
    RollbackStrategy,
};
use crate::credentials::Credentials;
use crate::errors::{AdapterEffect, AdapterError};

const PACKAGE: &str = "restconf";
const MAX_CHANGES: u32 = 1_000;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const DEFAULT_STREAM: &str = "/streams/NETCONF/JSON";
const DEFAULT_ROOT: &str = "/restconf";
const MAX_KEPT_TRANSACTIONS: usize = 1024;
const STEP_BODY_LIMIT: usize = 512;
const SENSITIVE_WORDS: [&str; 9] = [
    "password",
    "passwd",
    "secret",
    "token",
    "community",
    "passphrase",
    "private-key",
    "pre-shared",
    "psk",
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

fn sanitize(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn encode_value(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn local_name(name: &str) -> &str {
    name.split_once(':').map_or(name, |(_, local)| local)
}

fn is_sensitive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_WORDS.iter().any(|word| lower.contains(word))
}

fn has_sensitive_key(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(key, child)| is_sensitive_name(key) || has_sensitive_key(child)),
        Value::Array(items) => items.iter().any(has_sensitive_key),
        _ => false,
    }
}

/// `true` when every part of `new` is present, with the same value, in `current`.
fn is_subset(new: &Value, current: &Value) -> bool {
    match (new, current) {
        (Value::Object(n), Value::Object(c)) => n.iter().all(|(key, value)| {
            c.iter()
                .any(|(ck, cv)| local_name(ck) == local_name(key) && is_subset(value, cv))
        }),
        (Value::Array(n), Value::Array(c)) => n
            .iter()
            .all(|item| c.iter().any(|candidate| is_subset(item, candidate))),
        (a, b) => a == b,
    }
}

fn merge_json(target: &mut Value, new: Value) {
    match (target, new) {
        (Value::Object(old), Value::Object(update)) => {
            for (key, child) in update {
                match old.get_mut(&key) {
                    Some(existing) => merge_json(existing, child),
                    None => {
                        old.insert(key, child);
                    }
                }
            }
        }
        (Value::Array(old), Value::Array(update)) => old.extend(update),
        (slot, other) => *slot = other,
    }
}

fn is_missing(error: &RestconfError) -> bool {
    matches!(
        error,
        RestconfError::HttpStatus { status: 404, .. }
            | RestconfError::RestconfErrors { status: 404, .. }
    )
}

fn normalize_etag(etag: &str) -> String {
    let trimmed = etag.trim();
    let trimmed = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    trimmed.trim_matches('"').to_owned()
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

/// Converts a client error into an adapter error. `write` tells that a request that changes the
/// device (or an operation that may) was in flight, so a lost reply leaves the effect uncertain.
fn map_error(device: &str, error: RestconfError, write: bool) -> AdapterError {
    let uncertain = if write {
        AdapterEffect::Uncertain
    } else {
        AdapterEffect::Unchanged
    };
    match error {
        RestconfError::DeviceConflict { .. } => AdapterError::Conflict {
            device: device.to_owned(),
            message: "the device configuration changed since the preparation (ETag mismatch)"
                .to_owned(),
        },
        RestconfError::RestconfErrors {
            status,
            tag,
            message,
            ..
        } => AdapterError::RejectedByDevice {
            device: device.to_owned(),
            message: format!("HTTP {status} ({tag}): {message}"),
            effect: if status >= 500 {
                uncertain
            } else {
                AdapterEffect::Unchanged
            },
        },
        RestconfError::HttpStatus {
            status, message, ..
        } => AdapterError::RejectedByDevice {
            device: device.to_owned(),
            message: format!("HTTP {status}: {message}"),
            effect: if status >= 500 {
                uncertain
            } else {
                AdapterEffect::Unchanged
            },
        },
        RestconfError::RedirectRefused { status, target } => AdapterError::ProtocolViolation {
            reason: format!("HTTP redirect {status} refused to {target}"),
            effect: uncertain,
        },
        RestconfError::MessageTooBig { limit } => AdapterError::ProtocolViolation {
            reason: format!("response too big (limit {limit} bytes)"),
            effect: uncertain,
        },
        RestconfError::InvalidJson { reason } => AdapterError::ProtocolViolation {
            reason,
            effect: uncertain,
        },
        RestconfError::TimeoutExceeded {
            operation,
            duration,
        } => AdapterError::Timeout {
            operation,
            duration,
            effect: uncertain,
        },
        RestconfError::InvalidCertificate { reason } => AdapterError::Unreachable {
            device: device.to_owned(),
            reason: format!("invalid TLS certificate: {reason}"),
        },
        RestconfError::AuthenticationDenied { .. } => AdapterError::AuthFailed {
            device: device.to_owned(),
            reason: "credentials refused by the device".to_owned(),
        },
        RestconfError::Network { host, message } => {
            if write {
                AdapterError::Unavailable {
                    reason: format!("{host}: {message}"),
                    effect: AdapterEffect::Uncertain,
                }
            } else {
                AdapterError::Unreachable {
                    device: device.to_owned(),
                    reason: format!("{host}: {message}"),
                }
            }
        }
        RestconfError::NotSupported { operation } => AdapterError::NotSupported { operation },
    }
}

/// Replaces the effect of the error variants that carry one.
fn with_effect(error: AdapterError, effect: AdapterEffect) -> AdapterError {
    match error {
        AdapterError::Timeout {
            operation,
            duration,
            ..
        } => AdapterError::Timeout {
            operation,
            duration,
            effect,
        },
        AdapterError::RejectedByDevice {
            device, message, ..
        } => AdapterError::RejectedByDevice {
            device,
            message,
            effect,
        },
        AdapterError::ProtocolViolation { reason, .. } => {
            AdapterError::ProtocolViolation { reason, effect }
        }
        AdapterError::Unavailable { reason, .. } => AdapterError::Unavailable { reason, effect },
        other => other,
    }
}

// ------------------------------------------------------------------ settings

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthKind {
    Basic,
    Bearer,
    Mtls,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatchMode {
    Auto,
    Always,
    Never,
}

enum TlsSettings {
    Ca {
        ca_file: String,
        client_cert_file: Option<String>,
    },
    Pinned(String),
}

struct Settings {
    auth: AuthKind,
    tls: TlsSettings,
    root: Option<String>,
    patch: PatchMode,
    timeout: Duration,
    stream: String,
}

fn text_field(
    map: &Map<String, Value>,
    key: &str,
    field: &str,
) -> Result<Option<String>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(_) => Err(invalid_setting(field, "must be a non-empty string")),
    }
}

fn parse_settings(target: &ConnectionTarget) -> Result<Settings, AdapterError> {
    let value: Value = serde_json::from_str(&target.settings_json)
        .map_err(|_| invalid_setting("settings", "not valid JSON"))?;
    let Value::Object(map) = value else {
        return Err(invalid_setting("settings", "must be an object"));
    };
    let auth = match text_field(&map, "auth", "auth")?.as_deref() {
        Some("basic") => AuthKind::Basic,
        Some("bearer") => AuthKind::Bearer,
        Some("mtls") => AuthKind::Mtls,
        Some(_) => return Err(invalid_setting("auth", "must be basic, bearer or mtls")),
        None => return Err(invalid_setting("auth", "is required")),
    };
    let empty = Map::new();
    let tls_map = match map.get("tls") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(tls)) => tls,
        Some(_) => return Err(invalid_setting("tls", "must be an object")),
    };
    let ca_file = text_field(tls_map, "ca_file", "tls.ca_file")?;
    let pinned = text_field(tls_map, "pinned_sha256", "tls.pinned_sha256")?;
    let client_cert_file = text_field(tls_map, "client_cert_file", "tls.client_cert_file")?;
    let tls = match (pinned, ca_file) {
        (Some(pin), _) => TlsSettings::Pinned(pin),
        (None, Some(ca_file)) => TlsSettings::Ca {
            ca_file,
            client_cert_file,
        },
        (None, None) => match target.host_fingerprint.as_deref() {
            Some(pin) if !pin.is_empty() => TlsSettings::Pinned(pin.to_owned()),
            _ => {
                return Err(invalid_setting(
                    "tls",
                    "tls.ca_file or tls.pinned_sha256 is required",
                ));
            }
        },
    };
    let patch = match map.get("use_yang_patch") {
        None | Some(Value::Null) => PatchMode::Auto,
        Some(Value::String(mode)) if mode == "auto" => PatchMode::Auto,
        Some(Value::String(mode)) if mode == "always" => PatchMode::Always,
        Some(Value::String(mode)) if mode == "never" => PatchMode::Never,
        Some(Value::Bool(true)) => PatchMode::Always,
        Some(Value::Bool(false)) => PatchMode::Never,
        Some(_) => {
            return Err(invalid_setting(
                "use_yang_patch",
                "must be auto, always or never",
            ));
        }
    };
    let timeout = match map.get("timeouts") {
        None | Some(Value::Null) => RESTCONF_DEFAULT_TIMEOUT,
        Some(Value::Object(timeouts)) => match timeouts.get("request_seconds") {
            None => RESTCONF_DEFAULT_TIMEOUT,
            Some(seconds) => match seconds.as_u64() {
                Some(s) if (1..=3600).contains(&s) => Duration::from_secs(s),
                _ => {
                    return Err(invalid_setting(
                        "timeouts.request_seconds",
                        "must be an integer between 1 and 3600",
                    ));
                }
            },
        },
        Some(_) => return Err(invalid_setting("timeouts", "must be an object")),
    };
    Ok(Settings {
        auth,
        tls,
        root: text_field(&map, "root", "root")?,
        patch,
        timeout,
        stream: text_field(&map, "event_stream", "event_stream")?
            .unwrap_or_else(|| DEFAULT_STREAM.to_owned()),
    })
}

fn secret_of(credentials: &Credentials, key: &str, device: &str) -> Result<Secret, AdapterError> {
    let missing = || AdapterError::AuthFailed {
        device: device.to_owned(),
        reason: format!("missing credential `{key}`"),
    };
    let secret = credentials.secrets().get(key).ok_or_else(missing)?;
    let text =
        String::from_utf8(secret.as_bytes().to_vec()).map_err(|_| AdapterError::AuthFailed {
            device: device.to_owned(),
            reason: format!("credential `{key}` is not valid UTF-8"),
        })?;
    if text.is_empty() {
        return Err(missing());
    }
    Ok(Secret::new(text))
}

async fn read_file(path: &str, field: &str) -> Result<Vec<u8>, AdapterError> {
    let size = tokio::fs::metadata(path)
        .await
        .map_err(|_| invalid_setting(field, "the file cannot be read"))?
        .len();
    if size > MAX_FILE_BYTES {
        return Err(invalid_setting(field, "the file is too big"));
    }
    tokio::fs::read(path)
        .await
        .map_err(|_| invalid_setting(field, "the file cannot be read"))
}

// ------------------------------------------------------------------ instance paths

struct Target {
    /// RESTCONF resource identifier relative to `{+restconf}/data/`.
    resource: String,
    /// Member name of the body (last path segment, as written).
    member: String,
    /// The last segment selects a list entry.
    keyed: bool,
    sensitive: bool,
}

fn parse_segment(segment: &str) -> Result<(String, Vec<String>), String> {
    let (name, rest) = match segment.split_once('[') {
        Some((name, rest)) => (name, Some(rest)),
        None => (segment, None),
    };
    if name.is_empty()
        || name == ".."
        || name == "."
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':'))
    {
        return Err("invalid node name in the path".to_owned());
    }
    let mut values = Vec::new();
    if let Some(rest) = rest {
        let chars: Vec<char> = format!("[{rest}").chars().collect();
        let mut index = 0;
        while index < chars.len() {
            if chars.get(index) != Some(&'[') {
                return Err("invalid predicate in the path".to_owned());
            }
            index += 1;
            while chars.get(index).is_some_and(|c| *c != '=') {
                index += 1;
            }
            index += 1;
            let quote = match chars.get(index) {
                Some(q @ ('\'' | '"')) => *q,
                _ => return Err("predicate values must be quoted".to_owned()),
            };
            index += 1;
            let mut value = String::new();
            loop {
                match chars.get(index) {
                    Some(c) if *c == quote => break,
                    Some(c) => value.push(*c),
                    None => return Err("unterminated predicate".to_owned()),
                }
                index += 1;
            }
            index += 1;
            if chars.get(index) != Some(&']') {
                return Err("unterminated predicate".to_owned());
            }
            index += 1;
            values.push(value);
        }
    }
    Ok((name.to_owned(), values))
}

fn parse_path(path: &str) -> Result<Target, String> {
    let rest = path
        .trim()
        .strip_prefix('/')
        .ok_or_else(|| "the path must start with /".to_owned())?;
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_predicate = false;
    let mut quote: Option<char> = None;
    for ch in rest.chars() {
        current.push(ch);
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '[' => in_predicate = true,
                ']' => in_predicate = false,
                '\'' | '"' if in_predicate => quote = Some(ch),
                '/' if !in_predicate => {
                    current.pop();
                    segments.push(std::mem::take(&mut current));
                }
                _ => {}
            },
        }
    }
    segments.push(current);
    let mut resource = Vec::new();
    let mut member = String::new();
    let mut keyed = false;
    let mut sensitive = false;
    for segment in &segments {
        let (name, values) = parse_segment(segment)?;
        sensitive = sensitive || is_sensitive_name(&name);
        keyed = !values.is_empty();
        let mut text = name.clone();
        if keyed {
            let encoded: Vec<String> = values.iter().map(|v| encode_value(v)).collect();
            text.push('=');
            text.push_str(&encoded.join(","));
        }
        resource.push(text);
        member = name;
    }
    Ok(Target {
        resource: resource.join("/"),
        member,
        keyed,
        sensitive,
    })
}

// ------------------------------------------------------------------ edits and transactions

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditOp {
    Create,
    Merge,
    Replace,
    Delete,
}

impl EditOp {
    fn method(self) -> &'static str {
        match self {
            Self::Create | Self::Replace => "PUT",
            Self::Merge => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    fn patch_name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Merge => "merge",
            Self::Replace => "replace",
            Self::Delete => "delete",
        }
    }
}

/// Inverse request recorded for one edit.
#[derive(Clone)]
enum Undo {
    Delete(String),
    Put { resource: String, body: String },
}

#[derive(Clone)]
struct Edit {
    op: EditOp,
    resource: String,
    body: Option<String>,
    sensitive: bool,
    undo: Undo,
}

struct Prepared {
    token: String,
    edits: Vec<Edit>,
    patch: bool,
    base_etag: Option<String>,
}

struct Committed {
    undo: Vec<Undo>,
    in_progress: bool,
    reverted: bool,
}

#[derive(Default)]
struct Transactions {
    prepared: HashMap<String, Prepared>,
    committed: HashMap<String, Committed>,
    tx_reverts: HashMap<String, String>,
}

struct Device {
    client: RestconfClient,
    yang_patch: bool,
    stream: String,
    revert_lock: tokio::sync::Mutex<()>,
    transactions: Mutex<Transactions>,
}

struct Current {
    body: String,
    value: Value,
}

fn patch_document(edits: &[Edit]) -> Result<String, RestconfError> {
    let mut list = Vec::with_capacity(edits.len());
    for (index, edit) in edits.iter().enumerate() {
        let mut entry = Map::new();
        entry.insert("edit-id".to_owned(), Value::String((index + 1).to_string()));
        entry.insert(
            "operation".to_owned(),
            Value::String(edit.op.patch_name().to_owned()),
        );
        entry.insert(
            "target".to_owned(),
            Value::String(format!("/{}", edit.resource)),
        );
        if let Some(body) = &edit.body {
            let value: Value =
                serde_json::from_str(body).map_err(|_| RestconfError::InvalidJson {
                    reason: "an edit body is not valid JSON".to_owned(),
                })?;
            entry.insert("value".to_owned(), value);
        }
        list.push(Value::Object(entry));
    }
    Ok(
        json!({ "ietf-yang-patch:yang-patch": { "patch-id": "nos-restconf-patch", "edit": list } })
            .to_string(),
    )
}

fn plan_steps(root: &str, edits: &[Edit], patch: bool) -> Vec<NativeStep> {
    if patch {
        let summary: Vec<String> = edits
            .iter()
            .map(|e| format!("{} {}", e.op.patch_name(), e.resource))
            .collect();
        return vec![NativeStep {
            text: format!(
                "PATCH {root}/data application/yang-patch+json ({} edits: {})",
                edits.len(),
                summary.join("; ")
            ),
            sensitive: edits.iter().any(|e| e.sensitive),
        }];
    }
    edits
        .iter()
        .map(|edit| {
            let head = format!("{} {root}/data/{}", edit.op.method(), edit.resource);
            let text = match (&edit.body, edit.sensitive) {
                (_, true) => format!("{head} (value withheld)"),
                (Some(body), false) => {
                    let shown: String = body.chars().take(STEP_BODY_LIMIT).collect();
                    format!("{head} {shown}")
                }
                (None, false) => head,
            };
            NativeStep {
                text,
                sensitive: edit.sensitive,
            }
        })
        .collect()
}

async fn run_undo(client: &RestconfClient, undo: &[Undo]) -> Result<(), RestconfError> {
    for step in undo {
        match step {
            Undo::Delete(resource) => match client.delete(resource, None).await {
                Ok(()) => {}
                Err(error) if is_missing(&error) => {}
                Err(error) => return Err(error),
            },
            Undo::Put { resource, body } => {
                client.put(resource, body, None).await?;
            }
        }
    }
    Ok(())
}

fn undo_of(edits: &[Edit]) -> Vec<Undo> {
    edits.iter().rev().map(|e| e.undo.clone()).collect()
}

// ------------------------------------------------------------------ the backend

/// Built-in [`AdapterBackend`] wrapping `nos_connect::restconf_client::RestconfClient`.
pub struct RestconfBackend {
    devices: Mutex<HashMap<String, Arc<Device>>>,
    counter: AtomicU64,
}

impl RestconfBackend {
    /// Creates a new built-in RESTCONF backend instance.
    pub fn new() -> Result<Self, AdapterError> {
        Ok(Self {
            devices: Mutex::new(HashMap::new()),
            counter: AtomicU64::new(0),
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

    fn next_id(&self, prefix: &str) -> String {
        format!(
            "{prefix}-{}",
            self.counter.fetch_add(1, Ordering::Relaxed) + 1
        )
    }

    async fn connect_device(
        &self,
        target: &ConnectionTarget,
        credentials: &Credentials,
    ) -> Result<Device, AdapterError> {
        let name = target.device.as_str();
        let settings = parse_settings(target)?;
        let (auth, tls) = match (&settings.auth, &settings.tls) {
            (
                AuthKind::Mtls,
                TlsSettings::Ca {
                    ca_file,
                    client_cert_file,
                },
            ) => {
                let cert_file = client_cert_file.as_deref().ok_or_else(|| {
                    invalid_setting("tls.client_cert_file", "is required for mtls")
                })?;
                let key = secret_of(credentials, "private_key", name)?;
                let ca_pem = read_file(ca_file, "tls.ca_file").await?;
                let cert = read_file(cert_file, "tls.client_cert_file").await?;
                (
                    RestconfAuth::MutualTls,
                    RestconfTls::CaPem {
                        ca_pem,
                        client_cert_pem: Some(cert),
                        client_key_pem: Some(key),
                    },
                )
            }
            (AuthKind::Mtls, TlsSettings::Pinned(_)) => {
                return Err(invalid_setting("tls", "mtls needs tls.ca_file"));
            }
            (kind, tls) => {
                let auth = if *kind == AuthKind::Basic {
                    if credentials.username().is_empty() {
                        return Err(AdapterError::AuthFailed {
                            device: name.to_owned(),
                            reason: "missing user name".to_owned(),
                        });
                    }
                    RestconfAuth::Basic {
                        user: credentials.username().to_owned(),
                        password: secret_of(credentials, "password", name)?,
                    }
                } else {
                    RestconfAuth::Bearer {
                        token: secret_of(credentials, "token", name)?,
                    }
                };
                let tls = match tls {
                    TlsSettings::Ca { ca_file, .. } => RestconfTls::CaPem {
                        ca_pem: read_file(ca_file, "tls.ca_file").await?,
                        client_cert_pem: None,
                        client_key_pem: None,
                    },
                    TlsSettings::Pinned(pin) => RestconfTls::PinnedSha256 {
                        fingerprint_sha256: pin.clone(),
                    },
                };
                (auth, tls)
            }
        };
        let host = if target.address.contains(':') && !target.address.starts_with('[') {
            format!("[{}]", target.address)
        } else {
            target.address.clone()
        };
        let config = RestconfConfig {
            device: target.device.clone(),
            base_url: format!("https://{host}:{}", target.port),
            tls,
            auth,
            timeout: settings.timeout,
            max_body_bytes: RESTCONF_MAX_BODY_BYTES,
        };
        let mut client = RestconfClient::connect(config)
            .await
            .map_err(|e| map_error(name, e, false))?;
        match &settings.root {
            Some(root) => client
                .set_root(root)
                .map_err(|e| map_error(name, e, false))?,
            None => {
                client
                    .discover_root()
                    .await
                    .map_err(|e| map_error(name, e, false))?;
            }
        }
        // First authenticated request: checks the credentials now.
        client
            .get_raw(
                "",
                RestconfQuery {
                    depth: Some(1),
                    ..RestconfQuery::default()
                },
            )
            .await
            .map_err(|e| map_error(name, e, false))?;
        let supported = settings.patch != PatchMode::Never && client.supports_yang_patch().await;
        if settings.patch == PatchMode::Always && !supported {
            return Err(AdapterError::NotSupported {
                operation: "YANG-patch (RFC 8072) is not announced by the device".to_owned(),
            });
        }
        Ok(Device {
            client,
            yang_patch: supported,
            stream: settings.stream,
            revert_lock: tokio::sync::Mutex::new(()),
            transactions: Mutex::new(Transactions::default()),
        })
    }

    /// `ETag` of the data root, read with `depth=1` so that it stays cheap.
    async fn root_etag(&self, name: &str, device: &Device) -> Result<Option<String>, AdapterError> {
        let raw = device
            .client
            .get_raw(
                "",
                RestconfQuery {
                    depth: Some(1),
                    ..RestconfQuery::default()
                },
            )
            .await
            .map_err(|e| map_error(name, e, false))?;
        Ok(raw.etag)
    }

    async fn read_current(
        &self,
        name: &str,
        device: &Device,
        resource: &str,
    ) -> Result<Option<Current>, AdapterError> {
        match device
            .client
            .get_raw(resource, RestconfQuery::default())
            .await
        {
            Ok(raw) => {
                let parsed: Value = serde_json::from_str(&raw.body).map_err(|_| {
                    AdapterError::ProtocolViolation {
                        reason: "the device answered with invalid JSON".to_owned(),
                        effect: AdapterEffect::Unchanged,
                    }
                })?;
                let value = match &parsed {
                    Value::Object(map) if map.len() == 1 => {
                        map.values().next().cloned().unwrap_or(Value::Null)
                    }
                    other => other.clone(),
                };
                Ok(Some(Current {
                    body: raw.body,
                    value,
                }))
            }
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(map_error(name, error, false)),
        }
    }

    async fn plan_change(
        &self,
        name: &str,
        device: &Device,
        change: &Change,
    ) -> Result<Option<Edit>, AdapterError> {
        let target = parse_path(&change.path).map_err(|reason| validation(name, &reason))?;
        let current = self.read_current(name, device, &target.resource).await?;
        let resource = target.resource.clone();
        match change.op {
            ChangeOp::Delete | ChangeOp::Remove => match current {
                None if change.op == ChangeOp::Remove => Ok(None),
                None => Err(validation(
                    name,
                    &format!("cannot delete {}: the node does not exist", change.path),
                )),
                Some(cur) => Ok(Some(Edit {
                    op: EditOp::Delete,
                    resource: resource.clone(),
                    body: None,
                    sensitive: target.sensitive,
                    undo: Undo::Put {
                        resource,
                        body: cur.body,
                    },
                })),
            },
            ChangeOp::Create | ChangeOp::Merge | ChangeOp::Replace => {
                let value: Value = serde_json::from_str(&change.value_json)
                    .map_err(|_| validation(name, "the change value is not valid JSON"))?;
                let value = if target.keyed && !value.is_array() {
                    Value::Array(vec![value])
                } else {
                    value
                };
                let sensitive = target.sensitive || has_sensitive_key(&value);
                let mut member = Map::new();
                member.insert(target.member.clone(), value.clone());
                let body = Value::Object(member).to_string();
                let edit = |op: EditOp, undo: Undo| Edit {
                    op,
                    resource: resource.clone(),
                    body: Some(body.clone()),
                    sensitive,
                    undo,
                };
                match (change.op, current) {
                    (ChangeOp::Create, Some(_)) => Err(validation(
                        name,
                        &format!("cannot create {}: the node already exists", change.path),
                    )),
                    (_, None) => Ok(Some(edit(EditOp::Create, Undo::Delete(resource.clone())))),
                    (ChangeOp::Merge, Some(cur)) => {
                        if is_subset(&value, &cur.value) {
                            Ok(None)
                        } else {
                            Ok(Some(edit(
                                EditOp::Merge,
                                Undo::Put {
                                    resource: resource.clone(),
                                    body: cur.body,
                                },
                            )))
                        }
                    }
                    (_, Some(cur)) => {
                        if is_subset(&value, &cur.value) && is_subset(&cur.value, &value) {
                            Ok(None)
                        } else {
                            Ok(Some(edit(
                                EditOp::Replace,
                                Undo::Put {
                                    resource: resource.clone(),
                                    body: cur.body,
                                },
                            )))
                        }
                    }
                }
            }
        }
    }

    async fn read_tree(
        &self,
        name: &str,
        device: &Device,
        paths: &[String],
        content: RestconfContentQuery,
    ) -> Result<String, AdapterError> {
        let query = || RestconfQuery {
            content: Some(content),
            ..RestconfQuery::default()
        };
        if paths.is_empty() {
            let raw = device
                .client
                .get_raw("", query())
                .await
                .map_err(|e| map_error(name, e, false))?;
            let parsed: Value = serde_json::from_str(&raw.body)
                .map_err(|_| validation(name, "the device answered with invalid JSON"))?;
            let inner = match parsed {
                Value::Object(mut map)
                    if map.len() == 1 && map.contains_key("ietf-restconf:data") =>
                {
                    map.remove("ietf-restconf:data").unwrap_or(Value::Null)
                }
                other => other,
            };
            return Ok(inner.to_string());
        }
        let mut result = Value::Object(Map::new());
        for path in paths {
            let target = parse_path(path).map_err(|reason| validation(name, &reason))?;
            match device.client.get_raw(&target.resource, query()).await {
                Ok(raw) => {
                    let parsed: Value = serde_json::from_str(&raw.body)
                        .map_err(|_| validation(name, "the device answered with invalid JSON"))?;
                    merge_json(&mut result, parsed);
                }
                Err(error) if is_missing(&error) => {}
                Err(error) => return Err(map_error(name, error, false)),
            }
        }
        Ok(result.to_string())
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
        ordered.sort_by_key(|change| change.order);
        let base_etag = self.root_etag(name, &device).await?;
        let mut edits = Vec::new();
        for change in ordered {
            if let Some(edit) = self.plan_change(name, &device, change).await? {
                edits.push(edit);
            }
        }
        let patch = device.yang_patch && edits.len() > 1;
        let root = device.client.root_path().unwrap_or(DEFAULT_ROOT).to_owned();
        let plan = plan_steps(&root, &edits, patch);
        let token = self.next_id("rc");
        let nothing_to_do = edits.is_empty();
        if !dry_run {
            lock(&device.transactions).prepared.insert(
                transaction_id.to_owned(),
                Prepared {
                    token: token.clone(),
                    edits,
                    patch,
                    base_etag,
                },
            );
        }
        Ok(PreparedPlan {
            token,
            plan,
            nothing_to_do,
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
        let prepared = {
            let mut transactions = lock(&device.transactions);
            match transactions.prepared.get(transaction_id) {
                Some(p) if p.token == token => transactions.prepared.remove(transaction_id),
                _ => None,
            }
        }
        .ok_or_else(|| validation(name, "unknown or already finished prepared transaction"))?;

        let revert_token = self.next_id("rv");
        if prepared.edits.is_empty() {
            let mut transactions = lock(&device.transactions);
            transactions.tx_reverts.remove(transaction_id);
            transactions.committed.insert(
                revert_token.clone(),
                Committed {
                    undo: Vec::new(),
                    in_progress: false,
                    reverted: false,
                },
            );
            return Ok(CommitOutcome {
                revert_token,
                steps_applied: 0,
            });
        }

        // Nothing is written when the device changed since the preparation.
        if let Some(base) = &prepared.base_etag {
            let now = self.root_etag(name, &device).await?;
            if now.as_deref() != Some(base.as_str()) {
                return Err(AdapterError::Conflict {
                    device: name.to_owned(),
                    message: "the device configuration changed since the preparation".to_owned(),
                });
            }
        }

        let commit_res: Result<u32, (AdapterError, Vec<Undo>)> = if prepared.patch {
            let document = patch_document(&prepared.edits).map_err(|e| map_error(name, e, true))?;
            device
                .client
                .yang_patch("", &document, prepared.base_etag.as_deref())
                .await
                .map(|_| 1)
                .map_err(|e| (map_error(name, e, true), undo_of(&prepared.edits)))
        } else {
            self.commit_sequence(name, &device, &prepared).await
        };

        let steps_applied = match commit_res {
            Ok(steps) => steps,
            Err((error, partial_undo)) => {
                if error.effect() != AdapterEffect::Unchanged {
                    let mut transactions = lock(&device.transactions);
                    if transactions.committed.len() >= MAX_KEPT_TRANSACTIONS {
                        transactions.committed.retain(|_, c| !c.reverted);
                    }
                    transactions.committed.insert(
                        revert_token.clone(),
                        Committed {
                            undo: partial_undo,
                            in_progress: false,
                            reverted: false,
                        },
                    );
                    if transactions.tx_reverts.len() >= MAX_KEPT_TRANSACTIONS {
                        transactions.tx_reverts.clear();
                    }
                    transactions
                        .tx_reverts
                        .insert(transaction_id.to_owned(), revert_token);
                }
                return Err(error);
            }
        };

        let mut transactions = lock(&device.transactions);
        transactions.tx_reverts.remove(transaction_id);
        if transactions.committed.len() >= MAX_KEPT_TRANSACTIONS {
            transactions.committed.retain(|_, c| !c.reverted);
        }
        transactions.committed.insert(
            revert_token.clone(),
            Committed {
                undo: undo_of(&prepared.edits),
                in_progress: false,
                reverted: false,
            },
        );
        Ok(CommitOutcome {
            revert_token,
            steps_applied,
        })
    }

    /// Sends the edits one by one; a failure undoes the requests already applied and returns
    /// `(error, bounded_undo)` containing only `undo_of(&prepared.edits[..upto])` if recovery fails.
    async fn commit_sequence(
        &self,
        name: &str,
        device: &Device,
        prepared: &Prepared,
    ) -> Result<u32, (AdapterError, Vec<Undo>)> {
        let mut etag = prepared.base_etag.clone();
        let guarded = etag.is_some();
        let total = prepared.edits.len();
        let mut applied = 0_usize;
        for (idx, edit) in prepared.edits.iter().enumerate() {
            let result = match edit.op {
                EditOp::Create | EditOp::Replace => {
                    device
                        .client
                        .put(
                            &edit.resource,
                            edit.body.as_deref().unwrap_or("{}"),
                            etag.as_deref(),
                        )
                        .await
                }
                EditOp::Merge => {
                    device
                        .client
                        .patch(
                            &edit.resource,
                            edit.body.as_deref().unwrap_or("{}"),
                            etag.as_deref(),
                        )
                        .await
                }
                EditOp::Delete => {
                    device
                        .client
                        .delete_with_etag(&edit.resource, etag.as_deref())
                        .await
                }
            };
            match result {
                Ok(mut new_etag) => {
                    // SOUTH-11: when an intermediate 204 omits ETag, refresh root ETag or preserve
                    // the active guard instead of wiping `etag` to `None`.
                    if guarded && new_etag.is_none() && idx + 1 < total {
                        new_etag = self.root_etag(name, device).await.ok().flatten();
                    }
                    etag = if guarded { new_etag.or(etag) } else { None };
                    applied += 1;
                }
                Err(error) => {
                    let mapped = map_error(name, error, true);
                    let upto = if mapped.effect() == AdapterEffect::Uncertain {
                        applied + 1
                    } else {
                        applied
                    };
                    if upto == 0 {
                        return Err((mapped, Vec::new()));
                    }
                    let undo = undo_of(&prepared.edits[..upto]);
                    return match run_undo(&device.client, &undo).await {
                        Ok(()) => Err((with_effect(mapped, AdapterEffect::Unchanged), Vec::new())),
                        Err(undo_error) => Err((
                            AdapterError::Internal {
                                message: format!(
                                    "the commit failed and its undo failed too: {}",
                                    sanitize(&undo_error.to_string(), 256)
                                ),
                                effect: AdapterEffect::Modified,
                            },
                            undo,
                        )),
                    };
                }
            }
        }
        Ok(u32::try_from(applied).unwrap_or(u32::MAX))
    }

    async fn do_revert(
        &self,
        name: &str,
        transaction_id: &str,
        revert_token: &str,
    ) -> Result<(), AdapterError> {
        let device = self.device(name)?;
        let _revert_serial = device.revert_lock.lock().await;
        let (resolved_key, undo) = {
            let mut transactions = lock(&device.transactions);
            let key = if revert_token.is_empty() {
                transactions.tx_reverts.get(transaction_id).cloned()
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
            match transactions.committed.get_mut(&key) {
                None => {
                    return Err(AdapterError::RevertFailed {
                        device: name.to_owned(),
                        reason: "unknown revert token".to_owned(),
                        effect: AdapterEffect::Unchanged,
                    });
                }
                Some(c) if c.reverted => return Ok(()),
                Some(c) if c.in_progress => {
                    return Err(AdapterError::RevertFailed {
                        device: name.to_owned(),
                        reason: "revert already in progress".to_owned(),
                        effect: AdapterEffect::Uncertain,
                    });
                }
                Some(c) => {
                    c.in_progress = true;
                    (key, c.undo.clone())
                }
            }
        };
        struct InProgressGuard<'a> {
            transactions: &'a Mutex<Transactions>,
            key: String,
            completed: bool,
        }
        impl Drop for InProgressGuard<'_> {
            fn drop(&mut self) {
                if let Some(entry) = lock(self.transactions).committed.get_mut(&self.key) {
                    entry.in_progress = false;
                    if self.completed {
                        entry.reverted = true;
                        entry.undo.clear();
                    }
                }
            }
        }
        let mut guard = InProgressGuard {
            transactions: &device.transactions,
            key: resolved_key,
            completed: false,
        };
        run_undo(&device.client, &undo)
            .await
            .map_err(|e| AdapterError::RevertFailed {
                device: name.to_owned(),
                reason: sanitize(&e.to_string(), 256),
                effect: AdapterEffect::Uncertain,
            })?;
        guard.completed = true;
        Ok(())
    }
}

fn settings_schema() -> String {
    json!({
        "type": "object",
        "required": ["auth", "tls"],
        "properties": {
            "auth": { "type": "string", "enum": ["basic", "bearer", "mtls"] },
            "tls": {
                "type": "object",
                "properties": {
                    "ca_file": { "type": "string" },
                    "pinned_sha256": { "type": "string" },
                    "client_cert_file": { "type": "string" }
                }
            },
            "root": { "type": "string" },
            "use_yang_patch": { "type": "string", "enum": ["auto", "always", "never"] },
            "timeouts": {
                "type": "object",
                "properties": { "request_seconds": { "type": "integer", "minimum": 1, "maximum": 3600 } }
            },
            "event_stream": { "type": "string" }
        }
    })
    .to_string()
}

fn to_notification(device: &str, sequence: u64, event: RestconfEvent) -> AdapterNotification {
    let payload_json = if serde_json::from_str::<Value>(&event.data).is_ok() {
        event.data.clone()
    } else {
        Value::String(sanitize(&event.data, 4096)).to_string()
    };
    let kind = if event.data.contains("netconf-config-change") {
        NotificationKind::ConfigChange
    } else {
        NotificationKind::Event
    };
    AdapterNotification {
        device: device.to_owned(),
        sequence,
        time_ms: now_ms(),
        kind,
        severity: NotificationSeverity::Indeterminate,
        payload_json,
        native_text: sanitize(event.event.as_deref().unwrap_or(""), 256),
    }
}

impl AdapterBackend for RestconfBackend {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        Box::pin(async move {
            let atomic = {
                let devices = lock(&self.devices);
                !devices.is_empty() && devices.values().all(|d| d.yang_patch)
            };
            Ok(Capabilities {
                protocol_version: 1,
                adapter_name: "restconf".to_owned(),
                adapter_version: env!("CARGO_PKG_VERSION").to_owned(),
                atomic_commit: atomic,
                rollback: RollbackStrategy::InverseCommands,
                fingerprint: FingerprintKind::DeviceSignature,
                fingerprint_cheap: true,
                notifications: true,
                state_data: true,
                actions: true,
                needs_full_config: false,
                max_changes_per_prepare: MAX_CHANGES,
                native_plan_language: "http".to_owned(),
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
        Box::pin(async move {
            let handle = self.device(device)?;
            self.read_tree(device, &handle, filter, RestconfContentQuery::Config)
                .await
        })
    }

    fn get_state<'a>(
        &'a self,
        device: &'a str,
        paths: &'a [String],
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move {
            let handle = self.device(device)?;
            self.read_tree(device, &handle, paths, RestconfContentQuery::NonConfig)
                .await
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
                let mut transactions = lock(&handle.transactions);
                if transactions
                    .prepared
                    .get(transaction_id)
                    .is_some_and(|p| p.token == token)
                {
                    transactions.prepared.remove(transaction_id);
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
        Box::pin(async move {
            let handle = self.device(device)?;
            if let Some(etag) = self.root_etag(device, &handle).await? {
                return Ok(FingerprintValue {
                    kind: FingerprintKind::DeviceSignature,
                    value: normalize_etag(&etag),
                    taken_at_ms: now_ms(),
                });
            }
            let raw = handle
                .client
                .get_raw("", RestconfQuery::default())
                .await
                .map_err(|e| map_error(device, e, false))?;
            Ok(FingerprintValue {
                kind: FingerprintKind::HashOfConfig,
                value: hex(&Sha256::digest(raw.body.as_bytes())),
                taken_at_ms: now_ms(),
            })
        })
    }

    fn action<'a>(
        &'a self,
        device: &'a str,
        path: &'a str,
        input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move {
            let handle = self.device(device)?;
            let name = path.trim().trim_start_matches('/');
            if name.is_empty() || name.contains('/') || name.contains('[') {
                return Err(AdapterError::NotSupported {
                    operation: "only top-level RESTCONF operations (/module:operation)".to_owned(),
                });
            }
            serde_json::from_str::<Value>(input_json)
                .map_err(|_| validation(device, "the action input is not valid JSON"))?;
            let output = handle
                .client
                .invoke_rpc(name, Some(input_json))
                .await
                .map_err(|e| map_error(device, e, true))?;
            Ok(output.unwrap_or_else(|| "{}".to_owned()))
        })
    }

    fn notifications<'a>(
        &'a self,
        devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        Box::pin(async move {
            let mut sources = Vec::new();
            for name in devices {
                let handle = self.device(name)?;
                let receiver = handle
                    .client
                    .subscribe_events(&handle.stream)
                    .await
                    .map_err(|e| map_error(name, e, false))?;
                sources.push((name.clone(), receiver));
            }
            let (middle_tx, mut middle_rx) =
                mpsc::channel::<(String, Result<RestconfEvent, RestconfError>)>(64);
            for (name, mut receiver) in sources {
                let sender = middle_tx.clone();
                tokio::spawn(async move {
                    while let Some(item) = receiver.recv().await {
                        let failed = item.is_err();
                        if sender.send((name.clone(), item)).await.is_err() || failed {
                            break;
                        }
                    }
                });
            }
            drop(middle_tx);
            let (out_tx, out_rx) = mpsc::channel::<Result<AdapterNotification, AdapterError>>(64);
            tokio::spawn(async move {
                let mut sequence = 0_u64;
                while let Some((name, item)) = middle_rx.recv().await {
                    sequence += 1;
                    let out = match item {
                        Ok(event) => Ok(to_notification(&name, sequence, event)),
                        Err(error) => Err(map_error(&name, error, false)),
                    };
                    if out_tx.send(out).await.is_err() {
                        break;
                    }
                }
            });
            let stream: NotificationStream = Box::pin(ReceiverStream::new(out_rx));
            Ok(stream)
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

/// Factory called by [`crate::builtin::create`] for `BuiltinKind::Restconf`.
pub fn create() -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    Ok(Arc::new(RestconfBackend::new()?))
}

#[cfg(test)]
mod south_audit_tests {
    use super::*;
    use nos_connect::restconf_client::RestconfTls;
    use nos_testkit::sim_restconf::{SimRestconf, SimRestconfConfig, SimulatedFailure};

    #[tokio::test]
    async fn south01_restconf_rejects_empty_revert_after_success_and_bounds_failed_sequence_undo() {
        let sim_res = SimRestconf::start(SimRestconfConfig {
            initial_data: json!({ "m:top": {} }),
            ..SimRestconfConfig::default()
        })
        .await;
        assert!(sim_res.is_ok());
        let Ok(sim) = sim_res else {
            return;
        };

        let cfg = RestconfConfig {
            device: "rc1".into(),
            base_url: format!("https://localhost:{}", sim.address().port()),
            tls: RestconfTls::PinnedSha256 {
                fingerprint_sha256: sim.fingerprint_sha256().to_owned(),
            },
            auth: RestconfAuth::None,
            timeout: Duration::from_secs(5),
            max_body_bytes: RESTCONF_MAX_BODY_BYTES,
        };
        let client_res = RestconfClient::connect(cfg).await;
        assert!(client_res.is_ok());
        let Ok(mut client) = client_res else {
            sim.stop().await;
            return;
        };
        assert!(client.set_root("/restconf").is_ok());

        let backend_res = RestconfBackend::new();
        assert!(backend_res.is_ok());
        let Ok(backend) = backend_res else {
            sim.stop().await;
            return;
        };
        let dev = Arc::new(Device {
            client,
            yang_patch: false,
            stream: "NETCONF".into(),
            revert_lock: tokio::sync::Mutex::new(()),
            transactions: Mutex::new(Transactions::default()),
        });
        lock(&backend.devices).insert("rc1".into(), Arc::clone(&dev));

        // 1) Succeeded commit: `do_revert("rc1", "tx-ok", "")` MUST fail!
        {
            let mut txs = lock(&dev.transactions);
            txs.prepared.insert(
                "tx-ok".into(),
                Prepared {
                    token: "tok-ok".into(),
                    edits: vec![Edit {
                        op: EditOp::Create,
                        resource: "m:top/a".into(),
                        body: Some(r#"{"m:a":"1"}"#.into()),
                        sensitive: false,
                        undo: Undo::Delete("m:top/a".into()),
                    }],
                    patch: false,
                    base_etag: None,
                },
            );
        }
        let ok_res = backend.do_commit("rc1", "tx-ok", "tok-ok").await;
        assert!(ok_res.is_ok());
        if let Ok(committed) = ok_res {
            let spoof = backend.do_revert("rc1", "tx-ok", "").await;
            assert!(
                matches!(spoof, Err(AdapterError::RevertFailed { .. })),
                "empty revert_token must be rejected after succeeded RESTCONF commit"
            );
            let genuine = backend
                .do_revert("rc1", "tx-ok", &committed.revert_token)
                .await;
            assert!(genuine.is_ok());
        }

        // 2) Failed sequence at edit #0 of 3 (`ConnectionCut` -> `Uncertain`, `upto = 1`) with
        //    failed inline undo (`ConnectionCut` -> `Modified`): recorded undo MUST contain ONLY
        //    edit #0 (`m:top/a`) and NEVER never-sent edits #1 (`m:top/b`) or #2 (`m:top/c`)!
        sim.inject(SimulatedFailure::ConnectionCut).await;
        sim.inject(SimulatedFailure::ConnectionCut).await;
        {
            let mut txs = lock(&dev.transactions);
            txs.prepared.insert(
                "tx-part".into(),
                Prepared {
                    token: "tok-part".into(),
                    edits: vec![
                        Edit {
                            op: EditOp::Create,
                            resource: "m:top/a".into(),
                            body: Some(r#"{"m:a":"1"}"#.into()),
                            sensitive: false,
                            undo: Undo::Delete("m:top/a".into()),
                        },
                        Edit {
                            op: EditOp::Create,
                            resource: "m:top/b".into(),
                            body: Some(r#"{"m:b":"2"}"#.into()),
                            sensitive: false,
                            undo: Undo::Delete("m:top/b".into()),
                        },
                        Edit {
                            op: EditOp::Create,
                            resource: "m:top/c".into(),
                            body: Some(r#"{"m:c":"3"}"#.into()),
                            sensitive: false,
                            undo: Undo::Delete("m:top/c".into()),
                        },
                    ],
                    patch: false,
                    base_etag: None,
                },
            );
        }
        let part_res = backend.do_commit("rc1", "tx-part", "tok-part").await;
        assert!(part_res.is_err());
        {
            let txs = lock(&dev.transactions);
            let rv_key = txs.tx_reverts.get("tx-part").cloned();
            assert!(rv_key.is_some());
            if let Some(key) = rv_key
                && let Some(entry) = txs.committed.get(&key)
            {
                let targets: Vec<&str> = entry
                    .undo
                    .iter()
                    .map(|u| match u {
                        Undo::Delete(r) | Undo::Put { resource: r, .. } => r.as_str(),
                    })
                    .collect();
                assert_eq!(
                    targets,
                    vec!["m:top/a"],
                    "never-sent edits b and c must NOT be in partial undo: {targets:?}"
                );
            }
        }
        // Compensating revert with `revert_token = ""` succeeds on failed-commit recovery.
        let recovered = backend.do_revert("rc1", "tx-part", "").await;
        assert!(recovered.is_ok());

        sim.stop().await;
    }
}
