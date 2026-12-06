//! Scripted mock `nos.adapter.v1` gRPC server for unit and integration testing.

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::Stream;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::{Request, Response, Status};

use crate::errors::AdapterError;
use crate::protocol::v1;
use crate::protocol::v1::adapter_server::{Adapter, AdapterServer};
use crate::protocol::{MAX_SOCKET_PATH_BYTES, PROTOCOL_NAME, TOKEN_METADATA};

/// Scripted fail-point configuration for [`MockAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockFailPoint {
    /// RPC name (`Describe`, `Connect`, `GetConfig`, `Prepare`, `Commit`, etc.).
    pub rpc: String,
    /// Optional device filter (`None` matches any device).
    #[serde(default)]
    pub device: Option<String>,
    /// 1-based invocation count on which the fault fires.
    pub nth: u32,
    /// Fault payload returned on the matching call.
    pub fault: MockFaultSpec,
}

/// Scripted fault specification inside [`MockFailPoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockFaultSpec {
    /// Fault code name (`UNREACHABLE`, `REJECTED_BY_DEVICE`, `VALIDATION`, `NOT_CONNECTED`, etc.).
    pub code: String,
    /// Fault message.
    pub message: String,
    /// Effect name (`UNCHANGED`, `MODIFIED`, `UNCERTAIN`).
    pub effect: String,
    /// Whether the fault is retryable.
    #[serde(default)]
    pub retryable: bool,
}

/// Scripted notification emitted by [`MockAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockNotificationSpec {
    /// Delay in milliseconds before emitting this notification.
    pub after_ms: u64,
    /// Device inventory name.
    pub device: String,
    /// Kind (`EVENT`, `ALARM`, `CONFIG_CHANGE`, `STATE`).
    pub kind: String,
    /// Severity (`indeterminate`, `warning`, `minor`, `major`, `critical`, `cleared`).
    #[serde(default = "default_severity")]
    pub severity: String,
    /// JSON payload.
    #[serde(default)]
    pub payload: Value,
    /// Optional native text.
    #[serde(default)]
    pub native_text: String,
}

fn default_severity() -> String {
    "warning".to_owned()
}

/// Scripted capabilities block for [`MockScript`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockCapabilitiesSpec {
    /// Whether `atomic_commit` is declared.
    #[serde(default = "default_true")]
    pub atomic_commit: bool,
    /// Rollback strategy (`none`, `native`, `inverse_commands`, `snapshot_restore`).
    #[serde(default = "default_rollback")]
    pub rollback: String,
    /// Fingerprint kind (`none`, `hash_of_config`, `device_signature`).
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    /// Whether fingerprint is cheap.
    #[serde(default = "default_true")]
    pub fingerprint_cheap: bool,
    /// Notifications supported.
    #[serde(default)]
    pub notifications: bool,
    /// State data supported.
    #[serde(default)]
    pub state_data: bool,
    /// Actions supported.
    #[serde(default)]
    pub actions: bool,
    /// Whether `Prepare` requires `desired_config_json`.
    #[serde(default)]
    pub needs_full_config: bool,
    /// Maximum changes per `Prepare`.
    #[serde(default = "default_max_changes")]
    pub max_changes_per_prepare: u32,
    /// Optional native plan language.
    #[serde(default = "default_plan_lang")]
    pub native_plan_language: String,
}

fn default_true() -> bool {
    true
}
fn default_rollback() -> String {
    "native".to_owned()
}
fn default_fingerprint() -> String {
    "hash_of_config".to_owned()
}
fn default_max_changes() -> u32 {
    10_000
}
fn default_plan_lang() -> String {
    "mock".to_owned()
}

impl Default for MockCapabilitiesSpec {
    fn default() -> Self {
        Self {
            atomic_commit: true,
            rollback: default_rollback(),
            fingerprint: default_fingerprint(),
            fingerprint_cheap: true,
            notifications: false,
            state_data: false,
            actions: false,
            needs_full_config: false,
            max_changes_per_prepare: default_max_changes(),
            native_plan_language: default_plan_lang(),
        }
    }
}

/// Initial per-device state in [`MockScript`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockDeviceSpec {
    /// Initial configuration JSON object.
    #[serde(default)]
    pub config: Value,
    /// Initial operational state JSON object.
    #[serde(default)]
    pub state: Value,
}

/// Chaos injection options for testing supervision and failure handling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockChaosSpec {
    /// Never bind the Unix socket (simulates startup hang).
    #[serde(default)]
    pub never_listen: bool,
    /// Exit immediately when the named RPC is called.
    #[serde(default)]
    pub crash_on_call: Option<String>,
    /// Exit code used on `crash_on_call`.
    #[serde(default = "default_crash_code")]
    pub crash_exit_code: i32,
    /// Hang on `Ping` requests without replying.
    #[serde(default)]
    pub ignore_ping: bool,
    /// Print token and environment variable names to stdout for leak/redaction tests.
    #[serde(default)]
    pub print_secrets_to_stdout: bool,
    /// Number of stdout lines to emit rapidly for flood-protection tests.
    #[serde(default)]
    pub flood_stdout_lines: u32,
    /// Override `protocol_version` returned in `Describe`.
    #[serde(default = "default_proto_version")]
    pub protocol_version: u32,
}

fn default_crash_code() -> i32 {
    3
}
fn default_proto_version() -> u32 {
    1
}

impl Default for MockChaosSpec {
    fn default() -> Self {
        Self {
            never_listen: false,
            crash_on_call: None,
            crash_exit_code: default_crash_code(),
            ignore_ping: false,
            print_secrets_to_stdout: false,
            flood_stdout_lines: 0,
            protocol_version: default_proto_version(),
        }
    }
}

/// Full YAML/in-memory script driving a [`MockAdapter`].
///
/// ```
/// use nos_adapter::mock::MockScript;
///
/// let s = MockScript::default();
/// assert_eq!(s.chaos.protocol_version, 1);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockScript {
    /// Advertised adapter capabilities.
    #[serde(default)]
    pub capabilities: MockCapabilitiesSpec,
    /// Seeded devices by inventory name.
    #[serde(default)]
    pub devices: BTreeMap<String, MockDeviceSpec>,
    /// Scripted RPC fail points.
    #[serde(default)]
    pub fail_points: Vec<MockFailPoint>,
    /// Scripted notifications.
    #[serde(default)]
    pub notifications: Vec<MockNotificationSpec>,
    /// Chaos behavior flags.
    #[serde(default)]
    pub chaos: MockChaosSpec,
}

/// Redacted journal entry recorded by [`MockAdapter`] (never contains secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockJournalEntry {
    /// RPC name.
    pub rpc: String,
    /// Target device name if applicable.
    pub device: Option<String>,
    /// Sanitized arguments summary without secret values.
    pub args: Value,
    /// Timestamp in Unix milliseconds.
    pub ts_ms: u64,
}

// ------------------------------------------------------------------ small helpers

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(1)
        .max(1)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `bytes` random bytes in lowercase hexadecimal (system random source, hash fallback).
fn random_hex(bytes: usize, counter: u64) -> String {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    let read = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf));
    if read.is_err() {
        let seed = format!("{}-{}-{}", now_ms(), counter, std::process::id());
        let digest = Sha256::digest(seed.as_bytes());
        for (dst, src) in buf.iter_mut().zip(digest.iter()) {
            *dst = *src;
        }
    }
    hex(&buf)
}

/// Constant-time equality of two byte strings (the length is not hidden).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

fn fault(code: v1::FaultCode, message: impl Into<String>) -> v1::AdapterFault {
    v1::AdapterFault {
        code: code as i32,
        message: message.into(),
        effect: v1::FaultEffect::Unchanged as i32,
        retryable: false,
    }
}

fn normalized(name: &str, prefix: &str) -> String {
    let upper = name.trim().to_ascii_uppercase();
    upper.strip_prefix(prefix).unwrap_or(&upper).to_owned()
}

fn fault_code_of(name: &str) -> v1::FaultCode {
    match normalized(name, "FAULT_CODE_").as_str() {
        "UNREACHABLE" => v1::FaultCode::Unreachable,
        "AUTH_FAILED" => v1::FaultCode::AuthFailed,
        "TIMEOUT" => v1::FaultCode::Timeout,
        "REJECTED_BY_DEVICE" => v1::FaultCode::RejectedByDevice,
        "VALIDATION" => v1::FaultCode::Validation,
        "CONFLICT" => v1::FaultCode::Conflict,
        "NOT_SUPPORTED" => v1::FaultCode::NotSupported,
        "NOT_CONNECTED" => v1::FaultCode::NotConnected,
        "INTERNAL" => v1::FaultCode::Internal,
        _ => v1::FaultCode::Unspecified,
    }
}

fn fault_effect_of(name: &str) -> v1::FaultEffect {
    match normalized(name, "FAULT_EFFECT_").as_str() {
        "MODIFIED" => v1::FaultEffect::Modified,
        "UNCERTAIN" => v1::FaultEffect::Uncertain,
        _ => v1::FaultEffect::Unchanged,
    }
}

fn rollback_of(name: &str) -> v1::RollbackStrategy {
    match normalized(name, "ROLLBACK_STRATEGY_").as_str() {
        "NATIVE" => v1::RollbackStrategy::Native,
        "INVERSE_COMMANDS" => v1::RollbackStrategy::InverseCommands,
        "SNAPSHOT_RESTORE" => v1::RollbackStrategy::SnapshotRestore,
        _ => v1::RollbackStrategy::None,
    }
}

fn fingerprint_kind_of(name: &str) -> v1::FingerprintKind {
    match normalized(name, "FINGERPRINT_KIND_").as_str() {
        "HASH_OF_CONFIG" => v1::FingerprintKind::HashOfConfig,
        "DEVICE_SIGNATURE" => v1::FingerprintKind::DeviceSignature,
        _ => v1::FingerprintKind::None,
    }
}

fn notification_kind_of(name: &str) -> v1::NotificationKind {
    match normalized(name, "NOTIFICATION_KIND_").as_str() {
        "EVENT" => v1::NotificationKind::Event,
        "ALARM" => v1::NotificationKind::Alarm,
        "CONFIG_CHANGE" => v1::NotificationKind::ConfigChange,
        "STATE" => v1::NotificationKind::State,
        _ => v1::NotificationKind::Unspecified,
    }
}

fn severity_of(name: &str) -> v1::NotificationSeverity {
    match normalized(name, "NOTIFICATION_SEVERITY_").as_str() {
        "WARNING" => v1::NotificationSeverity::Warning,
        "MINOR" => v1::NotificationSeverity::Minor,
        "MAJOR" => v1::NotificationSeverity::Major,
        "CRITICAL" => v1::NotificationSeverity::Critical,
        "CLEARED" => v1::NotificationSeverity::Cleared,
        _ => v1::NotificationSeverity::Indeterminate,
    }
}

/// Canonical JSON text: object keys sorted recursively, no insignificant whitespace.
fn canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                if let Some(child) = map.get(key) {
                    canonical(child, out);
                }
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn config_hash(config: &Value) -> String {
    let mut text = String::new();
    canonical(config, &mut text);
    hex(Sha256::digest(text.as_bytes()).as_slice())
}

// ------------------------------------------------------------------ configuration tree edits

/// Splits an RFC 7951 instance identifier into object keys (list predicates are ignored).
fn split_path(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.split('[').next().unwrap_or(s).to_owned())
        .collect()
}

fn get_path<'a>(root: &'a Value, segments: &[String]) -> Option<&'a Value> {
    let mut current = root;
    for segment in segments {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn get_path_mut<'a>(root: &'a mut Value, segments: &[String]) -> Option<&'a mut Value> {
    let mut current = root;
    for segment in segments {
        current = current.as_object_mut()?.get_mut(segment)?;
    }
    Some(current)
}

fn set_path(root: &mut Value, segments: &[String], value: Value) -> Result<(), String> {
    let Some((last, parents)) = segments.split_last() else {
        *root = value;
        return Ok(());
    };
    let mut current = root;
    for segment in parents {
        let object = current
            .as_object_mut()
            .ok_or_else(|| format!("parent of `{segment}` is not an object"))?;
        current = object
            .entry(segment.clone())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    let object = current
        .as_object_mut()
        .ok_or_else(|| format!("parent of `{last}` is not an object"))?;
    object.insert(last.clone(), value);
    Ok(())
}

fn remove_path(root: &mut Value, segments: &[String]) -> bool {
    let Some((last, parents)) = segments.split_last() else {
        return false;
    };
    match get_path_mut(root, parents).and_then(Value::as_object_mut) {
        Some(object) => object.remove(last).is_some(),
        None => false,
    }
}

fn merge_value(target: &mut Value, source: Value) {
    match (target, source) {
        (Value::Object(dst), Value::Object(src)) => {
            for (key, value) in src {
                match dst.get_mut(&key) {
                    Some(existing) => merge_value(existing, value),
                    None => {
                        dst.insert(key, value);
                    }
                }
            }
        }
        (target, source) => *target = source,
    }
}

/// Inverse of one applied change: the previous value of a path (`None` when it did not exist).
#[derive(Debug, Clone)]
struct Inverse {
    segments: Vec<String>,
    previous: Option<Value>,
}

fn apply_change(config: &mut Value, change: &v1::Change) -> Result<Inverse, v1::AdapterFault> {
    let op = v1::ChangeOp::try_from(change.op)
        .map_err(|_| fault(v1::FaultCode::Validation, "unknown change operation"))?;
    let segments = split_path(&change.path);
    let previous = get_path(config, &segments).cloned();
    let parse = || -> Result<Value, v1::AdapterFault> {
        serde_json::from_str(&change.value_json).map_err(|_| {
            fault(
                v1::FaultCode::Validation,
                format!("invalid value_json for `{}`", change.path),
            )
        })
    };
    let edit_failed = |message: String| fault(v1::FaultCode::Validation, message);
    match op {
        v1::ChangeOp::Unspecified => {
            return Err(fault(
                v1::FaultCode::Validation,
                "unspecified change operation",
            ));
        }
        v1::ChangeOp::Create => {
            if previous.is_some() {
                return Err(fault(
                    v1::FaultCode::Conflict,
                    format!("`{}` already exists", change.path),
                ));
            }
            set_path(config, &segments, parse()?).map_err(edit_failed)?;
        }
        v1::ChangeOp::Merge => {
            let value = parse()?;
            match get_path_mut(config, &segments) {
                Some(existing) => merge_value(existing, value),
                None => set_path(config, &segments, value).map_err(edit_failed)?,
            }
        }
        v1::ChangeOp::Replace => {
            set_path(config, &segments, parse()?).map_err(edit_failed)?;
        }
        v1::ChangeOp::Delete => {
            if !remove_path(config, &segments) {
                return Err(fault(
                    v1::FaultCode::Conflict,
                    format!("`{}` does not exist", change.path),
                ));
            }
        }
        v1::ChangeOp::Remove => {
            remove_path(config, &segments);
        }
    }
    Ok(Inverse { segments, previous })
}

/// Applies `changes` in `order` to `config`; returns the inverses in application order.
fn apply_changes(
    config: &mut Value,
    changes: &[v1::Change],
) -> Result<Vec<Inverse>, v1::AdapterFault> {
    let mut ordered: Vec<&v1::Change> = changes.iter().collect();
    ordered.sort_by_key(|c| c.order);
    let mut inverses = Vec::with_capacity(ordered.len());
    for change in ordered {
        inverses.push(apply_change(config, change)?);
    }
    Ok(inverses)
}

fn apply_inverses(config: &mut Value, inverses: &[Inverse]) {
    for inverse in inverses.iter().rev() {
        match &inverse.previous {
            Some(value) => {
                let _ = set_path(config, &inverse.segments, value.clone());
            }
            None => {
                remove_path(config, &inverse.segments);
            }
        }
    }
}

fn op_name(op: i32) -> &'static str {
    match v1::ChangeOp::try_from(op) {
        Ok(v1::ChangeOp::Create) => "create",
        Ok(v1::ChangeOp::Merge) => "merge",
        Ok(v1::ChangeOp::Replace) => "replace",
        Ok(v1::ChangeOp::Delete) => "delete",
        Ok(v1::ChangeOp::Remove) => "remove",
        _ => "unspecified",
    }
}

// ------------------------------------------------------------------ shared state

struct Prepared {
    token: String,
    changes: Vec<v1::Change>,
}

struct RevertEntry {
    snapshot: Value,
    inverses: Vec<Inverse>,
    done: bool,
}

struct DeviceState {
    config: Value,
    state: Value,
    connected: bool,
    prepared: HashMap<String, Prepared>,
    reverts: HashMap<String, RevertEntry>,
    tx_reverts: HashMap<String, String>,
}

struct Inner {
    script: MockScript,
    name: String,
    token: String,
    exit_on_crash: bool,
    devices: Mutex<BTreeMap<String, DeviceState>>,
    journal: Mutex<Vec<MockJournalEntry>>,
    fail_counts: Mutex<Vec<u32>>,
    sequence: AtomicU64,
    ids: AtomicU64,
}

impl Inner {
    fn new(script: MockScript, token: &str, name: &str, exit_on_crash: bool) -> Self {
        let devices = script
            .devices
            .iter()
            .map(|(device, spec)| {
                let config = if spec.config.is_null() {
                    Value::Object(Map::new())
                } else {
                    spec.config.clone()
                };
                let state = if spec.state.is_null() {
                    Value::Object(Map::new())
                } else {
                    spec.state.clone()
                };
                (
                    device.clone(),
                    DeviceState {
                        config,
                        state,
                        connected: false,
                        prepared: HashMap::new(),
                        reverts: HashMap::new(),
                        tx_reverts: HashMap::new(),
                    },
                )
            })
            .collect();
        let fail_counts = vec![0; script.fail_points.len()];
        Self {
            script,
            name: name.to_owned(),
            token: token.to_owned(),
            exit_on_crash,
            devices: Mutex::new(devices),
            journal: Mutex::new(Vec::new()),
            fail_counts: Mutex::new(fail_counts),
            sequence: AtomicU64::new(0),
            ids: AtomicU64::new(0),
        }
    }

    fn new_token(&self) -> String {
        random_hex(16, self.ids.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, rpc: &str, device: Option<&str>, args: Value) {
        let mut journal = lock(&self.journal);
        let last = journal.last().map_or(0, |e| e.ts_ms);
        journal.push(MockJournalEntry {
            rpc: rpc.to_owned(),
            device: device.map(str::to_owned),
            args,
            ts_ms: now_ms().max(last),
        });
    }

    /// Scripted fault for this call, advancing the invocation counter of each matching fail point.
    fn scripted_fault(&self, rpc: &str, device: Option<&str>) -> Option<v1::AdapterFault> {
        let mut counts = lock(&self.fail_counts);
        let mut hit = None;
        for (index, point) in self.script.fail_points.iter().enumerate() {
            if point.rpc != rpc {
                continue;
            }
            if let Some(wanted) = &point.device
                && Some(wanted.as_str()) != device
            {
                continue;
            }
            let Some(count) = counts.get_mut(index) else {
                continue;
            };
            *count = count.saturating_add(1);
            if *count == point.nth && hit.is_none() {
                hit = Some(v1::AdapterFault {
                    code: fault_code_of(&point.fault.code) as i32,
                    message: point.fault.message.clone(),
                    effect: fault_effect_of(&point.fault.effect) as i32,
                    retryable: point.fault.retryable,
                });
            }
        }
        hit
    }

    /// Common entry of every RPC: journal, scripted crash, scripted fault.
    fn enter(
        &self,
        rpc: &str,
        device: Option<&str>,
        args: Value,
    ) -> Result<Option<v1::AdapterFault>, Box<Status>> {
        self.record(rpc, device, args);
        if self.script.chaos.crash_on_call.as_deref() == Some(rpc) {
            if self.exit_on_crash {
                std::process::exit(self.script.chaos.crash_exit_code);
            }
            return Err(Box::new(Status::aborted("scripted crash")));
        }
        Ok(self.scripted_fault(rpc, device))
    }

    fn with_device<T>(
        &self,
        device: &str,
        action: impl FnOnce(&mut DeviceState) -> Result<T, v1::AdapterFault>,
    ) -> Result<T, v1::AdapterFault> {
        let mut devices = lock(&self.devices);
        match devices.get_mut(device) {
            Some(state) => action(state),
            None => Err(fault(
                v1::FaultCode::Validation,
                format!("unknown device `{device}`"),
            )),
        }
    }

    fn capabilities(&self) -> v1::Capabilities {
        let caps = &self.script.capabilities;
        v1::Capabilities {
            protocol_version: self.script.chaos.protocol_version,
            adapter_name: self.name.clone(),
            adapter_version: env!("CARGO_PKG_VERSION").to_owned(),
            atomic_commit: caps.atomic_commit,
            rollback: rollback_of(&caps.rollback) as i32,
            fingerprint: fingerprint_kind_of(&caps.fingerprint) as i32,
            fingerprint_cheap: caps.fingerprint_cheap,
            notifications: caps.notifications,
            state_data: caps.state_data,
            actions: caps.actions,
            needs_full_config: caps.needs_full_config,
            max_changes_per_prepare: caps.max_changes_per_prepare,
            native_plan_language: caps.native_plan_language.clone(),
            settings_schema_json: String::new(),
        }
    }

    fn prepare(&self, request: &v1::PrepareRequest) -> v1::PrepareResponse {
        let caps = &self.script.capabilities;
        let limit = usize::try_from(caps.max_changes_per_prepare).unwrap_or(usize::MAX);
        let outcome = self.with_device(&request.device, |device| {
            if request.changes.len() > limit {
                return Err(fault(
                    v1::FaultCode::Validation,
                    "too many changes in one Prepare",
                ));
            }
            let mut copy = device.config.clone();
            apply_changes(&mut copy, &request.changes)?;
            let nothing_to_do = copy == device.config;
            let token = if request.dry_run {
                String::new()
            } else {
                let token = self.new_token();
                device.prepared.insert(
                    request.transaction_id.clone(),
                    Prepared {
                        token: token.clone(),
                        changes: request.changes.clone(),
                    },
                );
                token
            };
            Ok((token, nothing_to_do))
        });
        match outcome {
            Ok((token, nothing_to_do)) => {
                let mut ordered: Vec<&v1::Change> = request.changes.iter().collect();
                ordered.sort_by_key(|c| c.order);
                v1::PrepareResponse {
                    token,
                    plan: ordered
                        .into_iter()
                        .map(|c| v1::NativeStep {
                            text: format!("{} {}", op_name(c.op), c.path),
                            sensitive: false,
                        })
                        .collect(),
                    nothing_to_do,
                    warnings: Vec::new(),
                    fault: None,
                }
            }
            Err(f) => v1::PrepareResponse {
                fault: Some(f),
                ..Default::default()
            },
        }
    }

    fn commit(&self, request: &v1::CommitRequest) -> v1::CommitResponse {
        let rollback = rollback_of(&self.script.capabilities.rollback);
        let outcome = self.with_device(&request.device, |device| {
            let prepared = match device.prepared.get(&request.transaction_id) {
                Some(p) if constant_time_eq(p.token.as_bytes(), request.token.as_bytes()) => p,
                _ => {
                    return Err(fault(
                        v1::FaultCode::Validation,
                        "no matching prepared transaction",
                    ));
                }
            };
            let snapshot = device.config.clone();
            let mut next = snapshot.clone();
            let inverses = apply_changes(&mut next, &prepared.changes)?;
            let steps = u32::try_from(prepared.changes.len()).unwrap_or(u32::MAX);
            device.prepared.remove(&request.transaction_id);
            device.config = next;
            let revert_token = if rollback == v1::RollbackStrategy::None {
                String::new()
            } else {
                let revert_token = self.new_token();
                device.reverts.insert(
                    revert_token.clone(),
                    RevertEntry {
                        snapshot,
                        inverses,
                        done: false,
                    },
                );
                device
                    .tx_reverts
                    .insert(request.transaction_id.clone(), revert_token.clone());
                revert_token
            };
            Ok((revert_token, steps))
        });
        match outcome {
            Ok((revert_token, steps_applied)) => v1::CommitResponse {
                revert_token,
                steps_applied,
                fault: None,
            },
            Err(f) => v1::CommitResponse {
                fault: Some(f),
                ..Default::default()
            },
        }
    }

    fn revert(&self, request: &v1::RevertRequest) -> Option<v1::AdapterFault> {
        let rollback = rollback_of(&self.script.capabilities.rollback);
        let outcome = self.with_device(&request.device, |device| {
            if rollback == v1::RollbackStrategy::None {
                return Err(fault(v1::FaultCode::NotSupported, "rollback not supported"));
            }
            let key = if request.revert_token.is_empty() {
                device.tx_reverts.get(&request.transaction_id).cloned()
            } else {
                Some(request.revert_token.clone())
            };
            let Some(entry) = key.as_deref().and_then(|k| device.reverts.get_mut(k)) else {
                return Err(fault(v1::FaultCode::Validation, "unknown revert token"));
            };
            if entry.done {
                return Ok(());
            }
            entry.done = true;
            if rollback == v1::RollbackStrategy::InverseCommands {
                apply_inverses(&mut device.config, &entry.inverses);
            } else {
                device.config = entry.snapshot.clone();
            }
            Ok(())
        });
        outcome.err()
    }

    fn fingerprint(&self, device: &str) -> v1::FingerprintResponse {
        let kind = fingerprint_kind_of(&self.script.capabilities.fingerprint);
        if kind == v1::FingerprintKind::None {
            return v1::FingerprintResponse {
                fault: Some(fault(
                    v1::FaultCode::NotSupported,
                    "fingerprint not supported",
                )),
                ..Default::default()
            };
        }
        match self.with_device(device, |d| Ok(config_hash(&d.config))) {
            Ok(value) => v1::FingerprintResponse {
                kind: kind as i32,
                value,
                taken_at_ms: now_ms(),
                fault: None,
            },
            Err(f) => v1::FingerprintResponse {
                fault: Some(f),
                ..Default::default()
            },
        }
    }
}

// ------------------------------------------------------------------ gRPC service

fn args_device(device: &str) -> Option<&str> {
    Some(device)
}

/// `Inner::enter` with the boxed status unboxed (keeps helper signatures small).
macro_rules! enter {
    ($inner:expr, $($rest:expr),+) => {
        $inner.enter($($rest),+).map_err(|e| *e)
    };
}

struct Service {
    inner: Arc<Inner>,
}

type NotificationStream = Pin<Box<dyn Stream<Item = Result<v1::Notification, Status>> + Send>>;

#[tonic::async_trait]
impl Adapter for Service {
    async fn describe(
        &self,
        _request: Request<v1::DescribeRequest>,
    ) -> Result<Response<v1::DescribeResponse>, Status> {
        if let Some(f) = enter!(self.inner, "Describe", None, Value::Null)? {
            return Ok(Response::new(v1::DescribeResponse {
                fault: Some(f),
                ..Default::default()
            }));
        }
        Ok(Response::new(v1::DescribeResponse {
            capabilities: Some(self.inner.capabilities()),
            fault: None,
        }))
    }

    async fn connect(
        &self,
        request: Request<v1::ConnectRequest>,
    ) -> Result<Response<v1::ConnectResponse>, Status> {
        let req = request.into_inner();
        // Secret values never reach the journal: only the names of the secret keys are kept.
        let mut secret_keys: Vec<&String> = req
            .credentials
            .as_ref()
            .map(|c| c.secrets.keys().collect())
            .unwrap_or_default();
        secret_keys.sort();
        let args = serde_json::json!({
            "address": req.address,
            "port": req.port,
            "username": req.credentials.as_ref().map(|c| c.username.clone()),
            "secret_keys": secret_keys,
        });
        if let Some(f) = enter!(self.inner, "Connect", args_device(&req.device), args)? {
            return Ok(Response::new(v1::ConnectResponse { fault: Some(f) }));
        }
        let fault = self
            .inner
            .with_device(&req.device, |d| {
                d.connected = true;
                Ok(())
            })
            .err();
        Ok(Response::new(v1::ConnectResponse { fault }))
    }

    async fn disconnect(
        &self,
        request: Request<v1::DisconnectRequest>,
    ) -> Result<Response<v1::DisconnectResponse>, Status> {
        let req = request.into_inner();
        if let Some(f) = enter!(
            self.inner,
            "Disconnect",
            args_device(&req.device),
            Value::Null
        )? {
            return Ok(Response::new(v1::DisconnectResponse { fault: Some(f) }));
        }
        // Idempotent: an unknown device is not an error on close.
        let _ = self.inner.with_device(&req.device, |d| {
            d.connected = false;
            Ok(())
        });
        Ok(Response::new(v1::DisconnectResponse { fault: None }))
    }

    async fn get_config(
        &self,
        request: Request<v1::GetConfigRequest>,
    ) -> Result<Response<v1::GetConfigResponse>, Status> {
        let req = request.into_inner();
        let args = serde_json::json!({ "filter": req.filter });
        if let Some(f) = enter!(self.inner, "GetConfig", args_device(&req.device), args)? {
            return Ok(Response::new(v1::GetConfigResponse {
                fault: Some(f),
                ..Default::default()
            }));
        }
        let response = match self
            .inner
            .with_device(&req.device, |d| Ok(d.config.to_string()))
        {
            Ok(data_json) => v1::GetConfigResponse {
                data_json,
                fault: None,
            },
            Err(f) => v1::GetConfigResponse {
                fault: Some(f),
                ..Default::default()
            },
        };
        Ok(Response::new(response))
    }

    async fn get_state(
        &self,
        request: Request<v1::GetStateRequest>,
    ) -> Result<Response<v1::GetStateResponse>, Status> {
        let req = request.into_inner();
        let args = serde_json::json!({ "paths": req.paths });
        if let Some(f) = enter!(self.inner, "GetState", args_device(&req.device), args)? {
            return Ok(Response::new(v1::GetStateResponse {
                fault: Some(f),
                ..Default::default()
            }));
        }
        let supported = self.inner.script.capabilities.state_data;
        let response = match self.inner.with_device(&req.device, |d| {
            if supported {
                Ok(d.state.to_string())
            } else {
                Err(fault(
                    v1::FaultCode::NotSupported,
                    "state data not supported",
                ))
            }
        }) {
            Ok(data_json) => v1::GetStateResponse {
                data_json,
                fault: None,
            },
            Err(f) => v1::GetStateResponse {
                fault: Some(f),
                ..Default::default()
            },
        };
        Ok(Response::new(response))
    }

    async fn prepare(
        &self,
        request: Request<v1::PrepareRequest>,
    ) -> Result<Response<v1::PrepareResponse>, Status> {
        let req = request.into_inner();
        // Change values may carry secrets: only paths and operations are journaled.
        let changes: Vec<Value> = req
            .changes
            .iter()
            .map(|c| serde_json::json!({ "path": c.path, "op": op_name(c.op), "order": c.order }))
            .collect();
        let args = serde_json::json!({
            "transaction_id": req.transaction_id,
            "dry_run": req.dry_run,
            "changes": changes,
        });
        if let Some(f) = enter!(self.inner, "Prepare", args_device(&req.device), args)? {
            return Ok(Response::new(v1::PrepareResponse {
                fault: Some(f),
                ..Default::default()
            }));
        }
        Ok(Response::new(self.inner.prepare(&req)))
    }

    async fn commit(
        &self,
        request: Request<v1::CommitRequest>,
    ) -> Result<Response<v1::CommitResponse>, Status> {
        let req = request.into_inner();
        let args = serde_json::json!({ "transaction_id": req.transaction_id });
        if let Some(f) = enter!(self.inner, "Commit", args_device(&req.device), args)? {
            let rollback = rollback_of(&self.inner.script.capabilities.rollback);
            let record_undo = rollback != v1::RollbackStrategy::None
                && f.effect != v1::FaultEffect::Unchanged as i32;
            let token_if_undo = record_undo.then(|| self.inner.new_token());
            // A refused commit leaves nothing prepared behind; if the fault effect is uncertain
            // or modified and rollback is supported, record a transaction-keyed snapshot so a
            // compensating `Revert` with empty `revert_token` can restore the pre-commit state.
            let _ = self.inner.with_device(&req.device, |d| {
                let had_prepared = d.prepared.remove(&req.transaction_id).is_some();
                if had_prepared && let Some(revert_token) = token_if_undo.clone() {
                    d.reverts.insert(
                        revert_token.clone(),
                        RevertEntry {
                            snapshot: d.config.clone(),
                            inverses: Vec::new(),
                            done: false,
                        },
                    );
                    d.tx_reverts
                        .insert(req.transaction_id.clone(), revert_token);
                }
                Ok(())
            });
            return Ok(Response::new(v1::CommitResponse {
                fault: Some(f),
                ..Default::default()
            }));
        }
        Ok(Response::new(self.inner.commit(&req)))
    }

    async fn abort(
        &self,
        request: Request<v1::AbortRequest>,
    ) -> Result<Response<v1::AbortResponse>, Status> {
        let req = request.into_inner();
        let args = serde_json::json!({ "transaction_id": req.transaction_id });
        if let Some(f) = enter!(self.inner, "Abort", args_device(&req.device), args)? {
            return Ok(Response::new(v1::AbortResponse { fault: Some(f) }));
        }
        // Idempotent: aborting an unknown or already aborted transaction succeeds.
        let _ = self.inner.with_device(&req.device, |d| {
            d.prepared.remove(&req.transaction_id);
            Ok(())
        });
        Ok(Response::new(v1::AbortResponse { fault: None }))
    }

    async fn revert(
        &self,
        request: Request<v1::RevertRequest>,
    ) -> Result<Response<v1::RevertResponse>, Status> {
        let req = request.into_inner();
        let args = serde_json::json!({ "transaction_id": req.transaction_id });
        if let Some(f) = enter!(self.inner, "Revert", args_device(&req.device), args)? {
            return Ok(Response::new(v1::RevertResponse { fault: Some(f) }));
        }
        Ok(Response::new(v1::RevertResponse {
            fault: self.inner.revert(&req),
        }))
    }

    async fn fingerprint(
        &self,
        request: Request<v1::FingerprintRequest>,
    ) -> Result<Response<v1::FingerprintResponse>, Status> {
        let req = request.into_inner();
        if let Some(f) = enter!(
            self.inner,
            "Fingerprint",
            args_device(&req.device),
            Value::Null
        )? {
            return Ok(Response::new(v1::FingerprintResponse {
                fault: Some(f),
                ..Default::default()
            }));
        }
        Ok(Response::new(self.inner.fingerprint(&req.device)))
    }

    async fn action(
        &self,
        request: Request<v1::ActionRequest>,
    ) -> Result<Response<v1::ActionResponse>, Status> {
        let req = request.into_inner();
        // The input may carry secrets: only its size is journaled.
        let args = serde_json::json!({ "path": req.path, "input_bytes": req.input_json.len() });
        if let Some(f) = enter!(self.inner, "Action", args_device(&req.device), args)? {
            return Ok(Response::new(v1::ActionResponse {
                fault: Some(f),
                ..Default::default()
            }));
        }
        let supported = self.inner.script.capabilities.actions;
        let response = match self.inner.with_device(&req.device, |_| {
            if supported {
                Ok(serde_json::json!({ "path": req.path, "ok": true }).to_string())
            } else {
                Err(fault(v1::FaultCode::NotSupported, "actions not supported"))
            }
        }) {
            Ok(output_json) => v1::ActionResponse {
                output_json,
                fault: None,
            },
            Err(f) => v1::ActionResponse {
                fault: Some(f),
                ..Default::default()
            },
        };
        Ok(Response::new(response))
    }

    type NotificationsStream = NotificationStream;

    async fn notifications(
        &self,
        request: Request<v1::NotificationsRequest>,
    ) -> Result<Response<Self::NotificationsStream>, Status> {
        let req = request.into_inner();
        let args = serde_json::json!({ "devices": req.devices });
        if let Some(f) = enter!(self.inner, "Notifications", None, args)? {
            return Err(Status::unavailable(f.message));
        }
        if !self.inner.script.capabilities.notifications {
            return Err(Status::unimplemented("notifications not supported"));
        }
        let mut specs: Vec<MockNotificationSpec> = self
            .inner
            .script
            .notifications
            .iter()
            .filter(|n| req.devices.is_empty() || req.devices.contains(&n.device))
            .cloned()
            .collect();
        specs.sort_by_key(|n| n.after_ms);
        let (sender, receiver) = mpsc::channel(64);
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            for spec in specs {
                tokio::time::sleep_until(start + Duration::from_millis(spec.after_ms)).await;
                let notification = v1::Notification {
                    device: spec.device.clone(),
                    sequence: inner
                        .sequence
                        .fetch_add(1, Ordering::Relaxed)
                        .saturating_add(1),
                    time_ms: now_ms(),
                    kind: notification_kind_of(&spec.kind) as i32,
                    severity: severity_of(&spec.severity) as i32,
                    payload_json: spec.payload.to_string(),
                    native_text: spec.native_text.clone(),
                };
                if sender.send(Ok(notification)).await.is_err() {
                    return;
                }
            }
            // Keep the stream open until the client goes away.
            sender.closed().await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }

    async fn ping(
        &self,
        _request: Request<v1::PingRequest>,
    ) -> Result<Response<v1::PingResponse>, Status> {
        enter!(self.inner, "Ping", None, Value::Null)?;
        if self.inner.script.chaos.ignore_ping {
            std::future::pending::<()>().await;
        }
        let connected = lock(&self.inner.devices)
            .values()
            .filter(|d| d.connected)
            .count();
        Ok(Response::new(v1::PingResponse {
            adapter_time_ms: now_ms(),
            devices_connected: u32::try_from(connected).unwrap_or(u32::MAX),
        }))
    }
}

// ------------------------------------------------------------------ public handle and spawner

/// Handle to a running in-process [`MockAdapter`] instance.
pub struct MockHandle {
    socket_path: PathBuf,
    inner: Arc<Inner>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for MockHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockHandle")
            .field("socket_path", &self.socket_path)
            .finish_non_exhaustive()
    }
}

impl MockHandle {
    /// Unix socket path where the mock gRPC server is listening.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Simulates an out-of-band configuration change on `device` inside the mock.
    pub fn change_out_of_band(&self, device: &str, config: Value) -> Result<(), AdapterError> {
        let mut devices = lock(&self.inner.devices);
        match devices.get_mut(device) {
            Some(state) => {
                state.config = config;
                Ok(())
            }
            None => Err(AdapterError::Validation {
                device: device.to_owned(),
                message: "unknown device".to_owned(),
            }),
        }
    }

    /// Returns all recorded RPC journal entries (secrets redacted).
    pub fn journal(&self) -> Vec<MockJournalEntry> {
        lock(&self.inner.journal).clone()
    }

    /// Counts recorded calls matching `rpc`.
    pub fn calls(&self, rpc: &str) -> usize {
        lock(&self.inner.journal)
            .iter()
            .filter(|e| e.rpc == rpc)
            .count()
    }

    /// Stops the in-process mock server cleanly.
    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(Duration::from_secs(1), &mut task)
                .await
                .is_err()
        {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for MockHandle {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Constant-time check of the per-launch token carried by every call.
#[derive(Clone)]
struct TokenCheck {
    token: String,
}

impl tonic::service::Interceptor for TokenCheck {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let presented = request.metadata().get(TOKEN_METADATA);
        match presented {
            Some(value) if constant_time_eq(value.as_bytes(), self.token.as_bytes()) => Ok(request),
            _ => Err(Status::unauthenticated("missing or invalid adapter token")),
        }
    }
}

/// In-process scripted mock adapter server.
pub struct MockAdapter;

impl MockAdapter {
    /// Spawns an in-process `nos.adapter.v1` mock server on a Unix socket in `socket_dir`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_adapter::mock::{MockAdapter, MockScript};
    ///
    /// # async fn example() -> Result<(), nos_adapter::errors::AdapterError> {
    /// let _h = MockAdapter::spawn_in_process(
    ///     Path::new("/tmp"),
    ///     "00".repeat(32).as_str(),
    ///     MockScript::default(),
    /// ).await?;
    /// # Ok(()) }
    /// ```
    pub async fn spawn_in_process(
        socket_dir: &Path,
        token: &str,
        script: MockScript,
    ) -> Result<MockHandle, AdapterError> {
        let suffix = random_hex(4, 0);
        let socket = socket_dir.join(format!("mock-{suffix}.sock"));
        Self::spawn_at(&socket, token, "mock", script, false).await
    }

    /// Spawns the mock server on the Unix socket `socket` (used by `nos-mock-adapter`).
    ///
    /// With `exit_on_crash`, the scripted `crash_on_call` ends the whole process; otherwise it
    /// only fails the call. With `chaos.never_listen`, no socket is created.
    pub async fn spawn_at(
        socket: &Path,
        token: &str,
        name: &str,
        script: MockScript,
        exit_on_crash: bool,
    ) -> Result<MockHandle, AdapterError> {
        let io_error = |message: String| AdapterError::Io {
            path: socket.to_path_buf(),
            message,
        };
        if socket.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
            return Err(io_error("socket path too long".to_owned()));
        }
        let never_listen = script.chaos.never_listen;
        let inner = Arc::new(Inner::new(script, token, name, exit_on_crash));
        if never_listen {
            return Ok(MockHandle {
                socket_path: socket.to_path_buf(),
                inner,
                shutdown: None,
                task: None,
            });
        }
        match std::fs::remove_file(socket) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(e.to_string())),
        }
        let listener = UnixListener::bind(socket).map_err(|e| io_error(e.to_string()))?;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| io_error(e.to_string()))?;
        let service = AdapterServer::with_interceptor(
            Service {
                inner: Arc::clone(&inner),
            },
            TokenCheck {
                token: inner.token.clone(),
            },
        );
        let (shutdown, signal) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                    let _ = signal.await;
                })
                .await;
        });
        tracing::debug!(protocol = PROTOCOL_NAME, "mock adapter listening");
        Ok(MockHandle {
            socket_path: socket.to_path_buf(),
            inner,
            shutdown: Some(shutdown),
            task: Some(task),
        })
    }
}
