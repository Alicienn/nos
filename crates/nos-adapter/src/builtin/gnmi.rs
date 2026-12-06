//! Built-in gNMI adapter (`runtime.type: builtin`, `kind: gnmi`).
//!
//! The adapter works without any YANG schema, like the RESTCONF one: configuration is read as
//! raw RFC 7951 JSON (gNMI `Get` with `JSON_IETF`), changes are planned from the values currently
//! on the device and leave in **one** gNMI `Set` (atomic on the device: deletions, then
//! replacements, then updates). The values found at `prepare` time are watched: when they changed
//! at `commit` time nothing is written and the commit is a conflict. `Revert` replays the inverse
//! `Set` recorded at commit (the old values stay in memory only).
//!
//! The device is reached through the public API of [`nos_connect::gnmi::ClientGnmi`] (TLS is
//! mandatory: a pinned SHA-256 fingerprint or a CA file in the `tls` setting).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::{ConnectionError, WriteEffect};
use nos_connect::gnmi::{
    ClientGnmi, GnmiDataType, GnmiOrigin, GnmiParameters, GnmiPath, GnmiPathItem, GnmiScalar,
    GnmiUpdate, GnmiValue, PlanSet, VerificationTls,
};
use nos_connect::netconf_transport::{Secret, TransportTimeouts};
use serde_json::{Map, Number, Value, json};
use sha2::{Digest, Sha256};

use crate::backend::{
    AdapterBackend, BackendFuture, Capabilities, Change, ChangeOp, CommitOutcome, ConnectionTarget,
    FingerprintKind, FingerprintValue, NativeStep, NotificationStream, PingOutcome, PreparedPlan,
    RollbackStrategy,
};
use crate::credentials::Credentials;
use crate::errors::{AdapterEffect, AdapterError};

const PACKAGE: &str = "gnmi";
const MAX_CHANGES: u32 = 1_000;
const MAX_KEPT_TRANSACTIONS: usize = 1024;
const STEP_VALUE_LIMIT: usize = 512;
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

fn local_name(name: &str) -> &str {
    name.split_once(':').map_or(name, |(_, local)| local)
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
        (slot, other) => *slot = other,
    }
}

/// Converts a client error into an adapter error. `write` tells that a `Set` was in flight.
fn map_error(device: &str, error: &ConnectionError, write: bool) -> AdapterError {
    let effect = if write {
        match error.effect_writing() {
            WriteEffect::Unchanged => AdapterEffect::Unchanged,
            WriteEffect::Uncertain => AdapterEffect::Uncertain,
            WriteEffect::Modified => AdapterEffect::Modified,
        }
    } else {
        AdapterEffect::Unchanged
    };
    let text = sanitize(&error.to_string(), 512);
    match error.cause() {
        ConnectionError::GnmiStatus { code: 16, .. } => AdapterError::AuthFailed {
            device: device.to_owned(),
            reason: "credentials refused by the device".to_owned(),
        },
        ConnectionError::GnmiStatus { code: 10, .. } if write => AdapterError::Conflict {
            device: device.to_owned(),
            message: text,
        },
        ConnectionError::GnmiStatus {
            code: 3 | 5 | 6 | 7 | 9 | 11 | 12,
            ..
        } => AdapterError::RejectedByDevice {
            device: device.to_owned(),
            message: text,
            effect,
        },
        ConnectionError::GnmiStatus { .. } if write => AdapterError::RejectedByDevice {
            device: device.to_owned(),
            message: text,
            effect,
        },
        ConnectionError::GnmiStatus { .. } => AdapterError::Unreachable {
            device: device.to_owned(),
            reason: text,
        },
        ConnectionError::TimeoutExceeded {
            operation,
            duration,
        } => AdapterError::Timeout {
            operation: operation.clone(),
            duration: *duration,
            effect,
        },
        ConnectionError::InvalidCertificate { .. } | ConnectionError::Network { .. } => {
            AdapterError::Unreachable {
                device: device.to_owned(),
                reason: text,
            }
        }
        ConnectionError::UnsupportedFunction { function, .. } => AdapterError::NotSupported {
            operation: function.clone(),
        },
        ConnectionError::ModelAbsent { .. } => validation(device, &text),
        ConnectionError::InvalidGnmiResponse { .. }
        | ConnectionError::InvalidSetResponse { .. } => AdapterError::ProtocolViolation {
            reason: text,
            effect,
        },
        _ if write => AdapterError::RejectedByDevice {
            device: device.to_owned(),
            message: text,
            effect,
        },
        _ => AdapterError::Unreachable {
            device: device.to_owned(),
            reason: text,
        },
    }
}

/// `NOT_FOUND`: the path does not exist on the device.
fn is_missing(error: &ConnectionError) -> bool {
    matches!(error.cause(), ConnectionError::GnmiStatus { code: 5, .. })
}

// ------------------------------------------------------------------ settings

struct Settings {
    verification: VerificationTls,
    tls_name: Option<String>,
    origin: GnmiOrigin,
    target: Option<String>,
    read_paths: Vec<String>,
    required_models: Vec<String>,
    timeouts: TransportTimeouts,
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

fn text_list(map: &Map<String, Value>, key: &str) -> Result<Vec<String>, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(text) if !text.is_empty() => Ok(text.clone()),
                _ => Err(invalid_setting(key, "must be a list of non-empty strings")),
            })
            .collect(),
        Some(_) => Err(invalid_setting(key, "must be a list of strings")),
    }
}

fn seconds_field(
    map: &Map<String, Value>,
    key: &str,
    default: Duration,
) -> Result<Duration, AdapterError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(seconds) if (1..=3600).contains(&seconds) => Ok(Duration::from_secs(seconds)),
            _ => Err(invalid_setting(key, "must be between 1 and 3600 seconds")),
        },
        Some(_) => Err(invalid_setting(key, "must be a number of seconds")),
    }
}

fn parse_settings(target: &ConnectionTarget) -> Result<Settings, AdapterError> {
    let value: Value = serde_json::from_str(&target.settings_json)
        .map_err(|_| invalid_setting("settings", "not valid JSON"))?;
    let Value::Object(map) = value else {
        return Err(invalid_setting("settings", "must be a JSON object"));
    };
    if let Some(encoding) = text_field(&map, "encoding", "encoding")?
        && !encoding.eq_ignore_ascii_case("json_ietf")
    {
        return Err(invalid_setting("encoding", "only json_ietf is supported"));
    }
    let empty = Map::new();
    let tls = match map.get("tls") {
        Some(Value::Object(tls)) => tls,
        None | Some(Value::Null) => &empty,
        Some(_) => return Err(invalid_setting("tls", "must be an object")),
    };
    let pinned = text_field(tls, "pinned_sha256", "tls.pinned_sha256")?.or_else(|| {
        // Without a `tls` setting the fingerprint of the inventory pins the certificate.
        tls.is_empty()
            .then(|| {
                target
                    .host_fingerprint
                    .as_deref()
                    .map(inventory_fingerprint)
            })
            .flatten()
    });
    let ca_file = text_field(tls, "ca_file", "tls.ca_file")?;
    let tls_name = text_field(tls, "server_name", "tls.server_name")?;
    let verification = match (pinned, ca_file) {
        (Some(fingerprint), None) => VerificationTls::Fingerprint(fingerprint),
        (None, Some(file)) => VerificationTls::AuthorityFile(PathBuf::from(file)),
        _ => {
            return Err(invalid_setting(
                "tls",
                "exactly one of pinned_sha256 or ca_file is required (or a certificate fingerprint in the inventory)",
            ));
        }
    };
    let timeouts = match map.get("timeouts") {
        None | Some(Value::Null) => TransportTimeouts::default(),
        Some(Value::Object(t)) => {
            let defaults = TransportTimeouts::default();
            TransportTimeouts {
                connection: seconds_field(t, "connect_seconds", defaults.connection)?,
                response: seconds_field(t, "request_seconds", defaults.response)?,
            }
        }
        Some(_) => return Err(invalid_setting("timeouts", "must be an object")),
    };
    Ok(Settings {
        verification,
        tls_name,
        origin: GnmiOrigin::from_text(
            &text_field(&map, "origin", "origin")?.unwrap_or_else(|| "openconfig".to_owned()),
        ),
        target: text_field(&map, "target", "target")?,
        read_paths: text_list(&map, "read_paths")?,
        required_models: text_list(&map, "required_models")?,
        timeouts,
    })
}

/// Fingerprint of the inventory as the client wants it: hexadecimal digits only (an optional
/// `sha256:` prefix and `:` separators are dropped).
fn inventory_fingerprint(text: &str) -> String {
    let trimmed = text.trim();
    let trimmed = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    trimmed.chars().filter(|c| *c != ':').collect()
}

/// The `settings` object of a profile with a gNMI transport, as this adapter reads it (the
/// server derives it from the gNMI parameters of the profile).
pub fn profile_settings(
    encoding: &str,
    origin: &str,
    read_paths: &[String],
    required_models: &[String],
    target: Option<&str>,
) -> Value {
    let mut settings = Map::new();
    settings.insert("encoding".to_owned(), json!(encoding));
    settings.insert("origin".to_owned(), json!(origin));
    settings.insert("read_paths".to_owned(), json!(read_paths));
    settings.insert("required_models".to_owned(), json!(required_models));
    if let Some(target) = target {
        settings.insert("target".to_owned(), json!(target));
    }
    Value::Object(settings)
}

fn settings_schema() -> String {
    json!({
        "type": "object",
        "properties": {
            "tls": {
                "type": "object",
                "properties": {
                    "pinned_sha256": { "type": "string" },
                    "ca_file": { "type": "string" },
                    "server_name": { "type": "string" }
                }
            },
            "encoding": { "type": "string", "enum": ["json_ietf"] },
            "origin": { "type": "string" },
            "target": { "type": "string" },
            "read_paths": { "type": "array", "items": { "type": "string" } },
            "required_models": { "type": "array", "items": { "type": "string" } },
            "timeouts": {
                "type": "object",
                "properties": {
                    "connect_seconds": { "type": "integer", "minimum": 1, "maximum": 3600 },
                    "request_seconds": { "type": "integer", "minimum": 1, "maximum": 3600 }
                }
            }
        }
    })
    .to_string()
}

// ------------------------------------------------------------------ paths and JSON trees

/// Parses an RFC 7951 style path (`/mod:container/list[key='x']/leaf`) into gNMI elements (the
/// module prefixes are dropped: gNMI names are local). Returns the elements and whether the last
/// one is a list entry.
fn parse_path(path: &str) -> Result<Vec<GnmiPathItem>, String> {
    let rest = path
        .trim()
        .strip_prefix('/')
        .ok_or_else(|| "the path must start with /".to_owned())?;
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_predicate = false;
    let mut quote: Option<char> = None;
    for ch in rest.chars() {
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '[' => {
                    in_predicate = true;
                    current.push(ch);
                }
                ']' => {
                    in_predicate = false;
                    current.push(ch);
                }
                '\'' | '"' if in_predicate => {
                    quote = Some(ch);
                    current.push(ch);
                }
                '/' if !in_predicate => segments.push(std::mem::take(&mut current)),
                _ => current.push(ch),
            },
        }
    }
    if quote.is_some() || in_predicate {
        return Err("unterminated predicate in the path".to_owned());
    }
    segments.push(current);
    let mut items = Vec::new();
    for segment in segments {
        if segment.is_empty() {
            if items.is_empty() && segment.is_empty() && path.trim() == "/" {
                return Ok(Vec::new());
            }
            return Err("empty path segment".to_owned());
        }
        let (name, predicates) = match segment.find('[') {
            Some(position) => segment.split_at(position),
            None => (segment.as_str(), ""),
        };
        let name = local_name(name);
        if name.is_empty() {
            return Err("empty node name".to_owned());
        }
        let mut item = GnmiPathItem::new(name);
        let mut remaining = predicates;
        while !remaining.is_empty() {
            let body = remaining
                .strip_prefix('[')
                .ok_or_else(|| "malformed predicate".to_owned())?;
            let (key, after) = body
                .split_once('=')
                .ok_or_else(|| "predicate without '='".to_owned())?;
            let mut value = String::new();
            let mut chars = after.char_indices();
            let mut end = None;
            let mut open: Option<char> = None;
            for (index, ch) in &mut chars {
                match open {
                    Some(q) if ch == q => open = None,
                    Some(_) => value.push(ch),
                    None => match ch {
                        '\'' | '"' => open = Some(ch),
                        ']' => {
                            end = Some(index);
                            break;
                        }
                        _ => value.push(ch),
                    },
                }
            }
            let end = end.ok_or_else(|| "unterminated predicate".to_owned())?;
            item = item.with_key(local_name(key.trim()), &value);
            remaining = &after[end + 1..];
        }
        items.push(item);
    }
    Ok(items)
}

fn entry_matches(entry: &Value, keys: &BTreeMap<String, String>) -> bool {
    keys.iter().all(|(key, wanted)| match entry.get(key) {
        Some(Value::String(text)) => text == wanted,
        Some(other) => &other.to_string() == wanted,
        None => false,
    })
}

fn scalar_json(scalar: &GnmiScalar) -> Option<Value> {
    match scalar {
        GnmiScalar::Text(text) => Some(Value::String(text.clone())),
        GnmiScalar::Integer(n) => Some(Value::Number((*n).into())),
        GnmiScalar::UnsignedInteger(n) => Some(Value::Number((*n).into())),
        GnmiScalar::Boolean(b) => Some(Value::Bool(*b)),
        GnmiScalar::Floating(f) => Number::from_f64(*f).map(Value::Number),
        GnmiScalar::Bytes(bytes) => Some(Value::String(hex(bytes))),
    }
}

fn value_json(value: &GnmiValue) -> Option<Value> {
    match value {
        GnmiValue::JsonIetf(bytes) | GnmiValue::Json(bytes) => serde_json::from_slice(bytes).ok(),
        GnmiValue::Scalar(scalar) => scalar_json(scalar),
        GnmiValue::Array(items) => items
            .iter()
            .map(scalar_json)
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        GnmiValue::Unsupported(_) => None,
    }
}

/// Inserts `value` at `items` of the tree `root` (list entries are created on demand).
fn insert_at(root: &mut Value, items: &[GnmiPathItem], value: Value) {
    let mut current = root;
    for (index, item) in items.iter().enumerate() {
        if !current.is_object() {
            *current = Value::Object(Map::new());
        }
        let Some(object) = current.as_object_mut() else {
            return;
        };
        let last = index + 1 == items.len();
        if item.keys.is_empty() {
            if last {
                match object.get_mut(&item.name) {
                    Some(existing) => merge_json(existing, value),
                    None => {
                        object.insert(item.name.clone(), value);
                    }
                }
                return;
            }
            current = object
                .entry(item.name.clone())
                .or_insert_with(|| Value::Object(Map::new()));
        } else {
            let list = object
                .entry(item.name.clone())
                .or_insert_with(|| Value::Array(Vec::new()));
            if !list.is_array() {
                *list = Value::Array(Vec::new());
            }
            let Some(entries) = list.as_array_mut() else {
                return;
            };
            let position = match entries.iter().position(|e| entry_matches(e, &item.keys)) {
                Some(position) => position,
                None => {
                    let mut entry = Map::new();
                    for (key, wanted) in &item.keys {
                        entry.insert(key.clone(), Value::String(wanted.clone()));
                    }
                    entries.push(Value::Object(entry));
                    entries.len() - 1
                }
            };
            if last {
                merge_json(&mut entries[position], value);
                return;
            }
            current = &mut entries[position];
        }
    }
    // Empty path: the value is the content of the root.
    merge_json(current, value);
}

/// The value at `items` in `root`: a node, or the list entry for a keyed last element.
fn lookup<'a>(root: &'a Value, items: &[GnmiPathItem]) -> Option<&'a Value> {
    let mut current = root;
    for item in items {
        let child = current.get(&item.name)?;
        current = if item.keys.is_empty() {
            child
        } else {
            child
                .as_array()?
                .iter()
                .find(|entry| entry_matches(entry, &item.keys))?
        };
    }
    Some(current)
}

fn assemble(
    device: &str,
    notifications: &[nos_connect::gnmi::NotificationGnmi],
) -> Result<Value, AdapterError> {
    let mut root = Value::Object(Map::new());
    for notification in notifications {
        let updates = notification
            .absolute_paths()
            .map_err(|e| map_error(device, &e, false))?;
        for update in updates {
            let value =
                value_json(&update.value).ok_or_else(|| AdapterError::ProtocolViolation {
                    reason: "the device sent a value that is not JSON".to_owned(),
                    effect: AdapterEffect::Unchanged,
                })?;
            insert_at(&mut root, &update.path.elements, value);
        }
    }
    Ok(root)
}

// ------------------------------------------------------------------ transactions

struct Prepared {
    token: String,
    plan: PlanSet,
    undo: PlanSet,
    watch: Vec<GnmiPath>,
    base: String,
}

struct Committed {
    undo: PlanSet,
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
    client: tokio::sync::Mutex<ClientGnmi>,
    revert_lock: tokio::sync::Mutex<()>,
    origin: GnmiOrigin,
    target: Option<String>,
    read_paths: Vec<GnmiPath>,
    transactions: Mutex<Transactions>,
}

impl Device {
    fn path(&self, items: Vec<GnmiPathItem>) -> GnmiPath {
        let mut path = GnmiPath::root(self.origin.clone());
        for item in items {
            path = path.join(item);
        }
        path
    }
}

/// Built-in gNMI adapter.
pub struct GnmiBackend {
    devices: Mutex<HashMap<String, Arc<Device>>>,
    counter: AtomicU64,
}

impl GnmiBackend {
    fn new() -> Self {
        Self {
            devices: Mutex::new(HashMap::new()),
            counter: AtomicU64::new(1),
        }
    }

    fn next_id(&self, prefix: &str) -> String {
        format!(
            "{prefix}-{:x}-{}",
            now_ms(),
            self.counter.fetch_add(1, Ordering::Relaxed)
        )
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
        let settings = parse_settings(target)?;
        let password = match credentials.secrets().get("password") {
            Some(secret) => Some(Secret::new(
                String::from_utf8(secret.as_bytes().to_vec())
                    .map_err(|_| invalid_setting("password", "must be valid UTF-8"))?,
            )),
            None => None,
        };
        let tls_name = settings
            .tls_name
            .clone()
            .unwrap_or_else(|| target.address.clone());
        let mut params = GnmiParameters::new(
            &target.device,
            &target.address,
            &tls_name,
            settings.verification.clone(),
            credentials.username(),
            Secret::new(String::new()),
        )
        .with_port(target.port)
        .with_timeouts(settings.timeouts);
        params.password = password;
        let client = ClientGnmi::connect(params)
            .await
            .map_err(|e| map_error(&target.device, &e, false))?;
        if !settings.required_models.is_empty() {
            client
                .capabilities_negotiated()
                .require_models(PACKAGE, &settings.required_models)
                .map_err(|e| map_error(&target.device, &e, false))?;
        }
        let mut read_paths = Vec::new();
        for text in &settings.read_paths {
            read_paths.push(
                GnmiPath::parse(text, settings.origin.clone())
                    .map_err(|e| invalid_setting("read_paths", &sanitize(&e.to_string(), 200)))?,
            );
        }
        Ok(Device {
            client: tokio::sync::Mutex::new(client),
            revert_lock: tokio::sync::Mutex::new(()),
            origin: settings.origin,
            target: settings.target,
            read_paths,
            transactions: Mutex::new(Transactions::default()),
        })
    }

    /// Reads `paths` (or the configured roots) and returns the RFC 7951 JSON tree.
    async fn read_tree(
        &self,
        name: &str,
        device: &Device,
        filter: &[String],
        data_type: GnmiDataType,
    ) -> Result<String, AdapterError> {
        let paths: Vec<GnmiPath> = if filter.is_empty() {
            if device.read_paths.is_empty() {
                vec![GnmiPath::root(device.origin.clone())]
            } else {
                device.read_paths.clone()
            }
        } else {
            filter
                .iter()
                .map(|text| {
                    parse_path(text)
                        .map(|items| device.path(items))
                        .map_err(|reason| validation(name, &reason))
                })
                .collect::<Result<_, _>>()?
        };
        let notifications = device
            .client
            .lock()
            .await
            .read_notifications(&paths, data_type)
            .await
            .map_err(|e| map_error(name, &e, false))?;
        Ok(assemble(name, &notifications)?.to_string())
    }

    /// The current value at `path`, or `None` when it does not exist on the device.
    async fn read_current(
        &self,
        name: &str,
        device: &Device,
        path: &GnmiPath,
    ) -> Result<Option<Value>, AdapterError> {
        let result = device
            .client
            .lock()
            .await
            .read_notifications(std::slice::from_ref(path), GnmiDataType::Config)
            .await;
        let notifications = match result {
            Ok(notifications) => notifications,
            Err(error) if is_missing(&error) => return Ok(None),
            Err(error) => return Err(map_error(name, &error, false)),
        };
        let tree = assemble(name, &notifications)?;
        Ok(lookup(&tree, &path.elements).cloned())
    }

    async fn digest(
        &self,
        name: &str,
        device: &Device,
        watch: &[GnmiPath],
    ) -> Result<String, AdapterError> {
        let mut hasher = Sha256::new();
        for path in watch {
            let current = self.read_current(name, device, path).await?;
            hasher.update(path.to_string().as_bytes());
            hasher.update(
                current
                    .map_or_else(|| "absent".to_owned(), |v| v.to_string())
                    .as_bytes(),
            );
            hasher.update([0]);
        }
        Ok(hex(&hasher.finalize()))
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
        let mut plan = PlanSet {
            target: device.target.clone(),
            ..PlanSet::default()
        };
        let mut undo = PlanSet {
            target: device.target.clone(),
            ..PlanSet::default()
        };
        let mut watch = Vec::new();
        let mut sensitive_paths: Vec<String> = Vec::new();
        for change in ordered {
            let items = parse_path(&change.path).map_err(|reason| validation(name, &reason))?;
            if items.is_empty() {
                return Err(validation(name, "a change cannot target the root"));
            }
            let keyed = items.last().is_some_and(|item| !item.keys.is_empty());
            let sensitive_name = items.iter().any(|item| is_sensitive_name(&item.name));
            let path = device.path(items);
            let current = self.read_current(name, &device, &path).await?;
            let restore = |undo: &mut PlanSet, current: &Option<Value>| match current {
                Some(old) => undo.replacements.push(GnmiUpdate {
                    path: path.clone(),
                    value: GnmiValue::JsonIetf(old.to_string().into_bytes()),
                }),
                None => undo.deletions.push(path.clone()),
            };
            match change.op {
                ChangeOp::Delete | ChangeOp::Remove => match current {
                    None if change.op == ChangeOp::Remove => continue,
                    None => {
                        return Err(validation(
                            name,
                            &format!("cannot delete {}: the node does not exist", change.path),
                        ));
                    }
                    Some(_) => {
                        plan.deletions.push(path.clone());
                        restore(&mut undo, &current);
                        watch.push(path.clone());
                        if sensitive_name {
                            sensitive_paths.push(path.to_string());
                        }
                    }
                },
                ChangeOp::Create | ChangeOp::Merge | ChangeOp::Replace => {
                    let mut value: Value = serde_json::from_str(&change.value_json)
                        .map_err(|_| validation(name, "the change value is not valid JSON"))?;
                    if keyed && let Value::Array(mut entries) = value {
                        if entries.len() != 1 {
                            return Err(validation(
                                name,
                                "a list entry change must carry exactly one entry",
                            ));
                        }
                        value = entries.remove(0);
                    }
                    let sensitive = sensitive_name || has_sensitive_key(&value);
                    let update = GnmiUpdate {
                        path: path.clone(),
                        value: GnmiValue::JsonIetf(value.to_string().into_bytes()),
                    };
                    match (change.op, &current) {
                        (ChangeOp::Create, Some(_)) => {
                            return Err(validation(
                                name,
                                &format!("cannot create {}: the node already exists", change.path),
                            ));
                        }
                        (ChangeOp::Merge, Some(cur)) if is_subset(&value, cur) => continue,
                        (ChangeOp::Replace, Some(cur))
                            if is_subset(&value, cur) && is_subset(cur, &value) =>
                        {
                            continue;
                        }
                        (ChangeOp::Replace, _) => plan.replacements.push(update),
                        _ => plan.updates.push(update),
                    }
                    restore(&mut undo, &current);
                    watch.push(path.clone());
                    if sensitive {
                        sensitive_paths.push(path.to_string());
                    }
                }
            }
        }
        let nothing_to_do = plan.is_empty();
        let steps = plan_steps(&plan, &sensitive_paths);
        let token = self.next_id("gn");
        if !dry_run && !nothing_to_do {
            let base = self.digest(name, &device, &watch).await?;
            lock(&device.transactions).prepared.insert(
                transaction_id.to_owned(),
                Prepared {
                    token: token.clone(),
                    plan,
                    undo,
                    watch,
                    base,
                },
            );
        } else if !dry_run {
            lock(&device.transactions).prepared.insert(
                transaction_id.to_owned(),
                Prepared {
                    token: token.clone(),
                    plan,
                    undo,
                    watch,
                    base: String::new(),
                },
            );
        }
        Ok(PreparedPlan {
            token,
            plan: steps,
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
        if prepared.plan.is_empty() {
            let mut transactions = lock(&device.transactions);
            transactions.committed.insert(
                revert_token.clone(),
                Committed {
                    undo: PlanSet::default(),
                    in_progress: false,
                    reverted: false,
                },
            );
            if transactions.tx_reverts.len() >= MAX_KEPT_TRANSACTIONS {
                transactions.tx_reverts.clear();
            }
            transactions
                .tx_reverts
                .insert(transaction_id.to_owned(), revert_token.clone());
            return Ok(CommitOutcome {
                revert_token,
                steps_applied: 0,
            });
        }
        // Nothing is written when the watched values changed since the preparation.
        let now = self.digest(name, &device, &prepared.watch).await?;
        if now != prepared.base {
            return Err(AdapterError::Conflict {
                device: name.to_owned(),
                message: "the device configuration changed since the preparation".to_owned(),
            });
        }
        let apply_res = device
            .client
            .lock()
            .await
            .apply(&prepared.plan)
            .await
            .map_err(|e| map_error(name, &e, true));
        if let Err(error) = apply_res {
            if error.effect() != AdapterEffect::Unchanged {
                let mut transactions = lock(&device.transactions);
                if transactions.committed.len() >= MAX_KEPT_TRANSACTIONS {
                    transactions.committed.retain(|_, c| !c.reverted);
                }
                transactions.committed.insert(
                    revert_token.clone(),
                    Committed {
                        undo: prepared.undo,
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
        let steps_applied = u32::try_from(prepared.plan.operation_count()).unwrap_or(u32::MAX);
        let mut transactions = lock(&device.transactions);
        if transactions.committed.len() >= MAX_KEPT_TRANSACTIONS {
            transactions.committed.retain(|_, c| !c.reverted);
        }
        transactions.committed.insert(
            revert_token.clone(),
            Committed {
                undo: prepared.undo,
                in_progress: false,
                reverted: false,
            },
        );
        if transactions.tx_reverts.len() >= MAX_KEPT_TRANSACTIONS {
            transactions.tx_reverts.clear();
        }
        transactions
            .tx_reverts
            .insert(transaction_id.to_owned(), revert_token.clone());
        Ok(CommitOutcome {
            revert_token,
            steps_applied,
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
                        entry.undo = PlanSet::default();
                    }
                }
            }
        }
        let mut guard = InProgressGuard {
            transactions: &device.transactions,
            key: resolved_key,
            completed: false,
        };
        if !undo.is_empty() {
            device.client.lock().await.apply(&undo).await.map_err(|e| {
                AdapterError::RevertFailed {
                    device: name.to_owned(),
                    reason: sanitize(&e.to_string(), 256),
                    effect: match e.effect_writing() {
                        WriteEffect::Unchanged => AdapterEffect::Unchanged,
                        _ => AdapterEffect::Uncertain,
                    },
                }
            })?;
        }
        guard.completed = true;
        Ok(())
    }
}

/// Human readable steps, in wire order. The values of sensitive nodes are withheld.
fn plan_steps(plan: &PlanSet, sensitive_paths: &[String]) -> Vec<NativeStep> {
    let mut steps = Vec::new();
    for path in &plan.deletions {
        steps.push(NativeStep {
            text: format!("gNMI Set delete {path}"),
            sensitive: false,
        });
    }
    let mut writes = |verb: &str, updates: &[GnmiUpdate]| {
        for update in updates {
            let shown = path_text(&update.path);
            let sensitive = sensitive_paths.contains(&shown);
            let text = if sensitive {
                format!("gNMI Set {verb} {shown} (value withheld)")
            } else {
                let body = match &update.value {
                    GnmiValue::JsonIetf(bytes) | GnmiValue::Json(bytes) => {
                        String::from_utf8_lossy(bytes).into_owned()
                    }
                    _ => String::new(),
                };
                let body: String = body.chars().take(STEP_VALUE_LIMIT).collect();
                format!("gNMI Set {verb} {shown} {body}")
            };
            steps.push(NativeStep { text, sensitive });
        }
    };
    writes("replace", &plan.replacements);
    writes("update", &plan.updates);
    steps
}

fn path_text(path: &GnmiPath) -> String {
    path.to_string()
}

impl AdapterBackend for GnmiBackend {
    fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
        Box::pin(async move {
            Ok(Capabilities {
                protocol_version: 1,
                adapter_name: PACKAGE.to_owned(),
                adapter_version: env!("CARGO_PKG_VERSION").to_owned(),
                atomic_commit: true,
                rollback: RollbackStrategy::InverseCommands,
                fingerprint: FingerprintKind::HashOfConfig,
                fingerprint_cheap: false,
                notifications: false,
                state_data: true,
                actions: false,
                needs_full_config: false,
                max_changes_per_prepare: MAX_CHANGES,
                native_plan_language: "gnmi".to_owned(),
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
            let removed = lock(&self.devices).remove(device);
            if let Some(handle) = removed
                && let Ok(handle) = Arc::try_unwrap(handle)
            {
                let _ = handle.client.into_inner().close().await;
            }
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
            self.read_tree(device, &handle, filter, GnmiDataType::Config)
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
            self.read_tree(device, &handle, paths, GnmiDataType::State)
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
            let tree = self
                .read_tree(device, &handle, &[], GnmiDataType::Config)
                .await?;
            Ok(FingerprintValue {
                kind: FingerprintKind::HashOfConfig,
                value: hex(&Sha256::digest(tree.as_bytes())),
                taken_at_ms: now_ms(),
            })
        })
    }

    fn action<'a>(
        &'a self,
        _device: &'a str,
        _path: &'a str,
        _input_json: &'a str,
    ) -> BackendFuture<'a, Result<String, AdapterError>> {
        Box::pin(async move {
            Err(AdapterError::NotSupported {
                operation: "gNMI has no YANG action call".to_owned(),
            })
        })
    }

    fn notifications<'a>(
        &'a self,
        _devices: &'a [String],
    ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
        Box::pin(async move {
            Err(AdapterError::NotSupported {
                operation: "gNMI Subscribe through the built-in adapter".to_owned(),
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

/// Factory called by [`crate::builtin::create`] for `BuiltinKind::Gnmi`.
pub fn create() -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    Ok(Arc::new(GnmiBackend::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_path_reads_prefixes_and_keys() {
        let items = parse_path("/oc-if:interfaces/interface[name='Ethernet1']/config/mtu")
            .expect("valid path");
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].name, "interfaces");
        assert_eq!(
            items[1].keys.get("name").map(String::as_str),
            Some("Ethernet1")
        );
        assert!(parse_path("interfaces").is_err());
        assert!(parse_path("/a[b='x").is_err());
    }

    #[test]
    fn insert_and_lookup_round_trip_list_entries() {
        let mut root = Value::Object(Map::new());
        let entry = parse_path("/interfaces/interface[name=e1]/config").expect("path");
        insert_at(&mut root, &entry, json!({"mtu": 1500}));
        let found = lookup(&root, &entry).expect("value present");
        assert_eq!(found, &json!({"mtu": 1500}));
        let list = parse_path("/interfaces/interface[name=e1]").expect("path");
        assert_eq!(
            lookup(&root, &list).expect("entry"),
            &json!({"name": "e1", "config": {"mtu": 1500}})
        );
        let other = parse_path("/interfaces/interface[name=e2]").expect("path");
        assert!(lookup(&root, &other).is_none());
    }
}
