//! gNMI simulator and control client (contract of WP502, implementation of WP511).
//!
//! The simulator is an **in-process** gNMI server (`tonic`, TLS mandatory)
//! that imitates a device: `Capabilities`, `Get`, `Set` (atomic transaction, order
//! `delete`, `replace`, `update`) and `Subscribe` (`ONCE`, `POLL`, `STREAM`). It can also **misbehave**
//! on demand (gRPC statuses, cut, silence, delay, deliberate defaults)
//! and keeps a **log of received requests** (exact protobuf bytes) to
//! prove "plan displayed = plan sent" (`BRIEF-SIG-1`).
//!
//! The control client ([`GnmiControlClient`]) speaks gNMI to this simulator **or to an external device**, without
//! any dependency on `nos-connect`: `nos-testkit` is an independent oracle (CATALOGUE 6.5). No `tonic` or `prost`
//! type appears in the public API.
//!
//! The full contract (rules, orders, limits, security) is in
//! `agentwork/proposals/contrats/WP502-contrat-j5-testkit.md`. The bodies are The protobuf definitions are private;
//! the public API uses independent control types.
//!
//! ```no_run
//! use nos_testkit::sim_gnmi::{
//!     GnmiControlClient, ConfigGnmiSimulator, FixtureTls, OptionsFixtureTls,
//!     GnmiControlParameters, GnmiSimulator, TlsControlVerification,
//! };
//! # async fn exemple() -> Result<(), nos_testkit::sim_gnmi::TestkitError> {
//! let fixture = FixtureTls::generate(&OptionsFixtureTls::by_default())?;
//! let config = ConfigGnmiSimulator::new_value("eos-sim-1", fixture.identity_server());
//! let sim = GnmiSimulator::start(config).await?;
//! let params = GnmiControlParameters::new(
//!     sim.address(),
//!     "localhost",
//!     TlsControlVerification::Authority(fixture.pem_authority.clone()),
//! );
//! let client = GnmiControlClient::connect(params).await?;
//! let capabilities = client.capabilities().await?;
//! assert!(!capabilities.version_gnmi.is_empty());
//! sim.stop().await;
//! # Ok(())
//! # }
//! ```

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, RwLock, broadcast};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

use prost::Message;
use serde_json::Value;
use thiserror::Error;

use crate::sim_behaviors::{Random, Latency, Repetition};

/// Protobuf gNMI messages, private to the module.
#[expect(clippy::result_large_err)] // The generated interfaces reuse the tonic signatures.
#[expect(clippy::enum_variant_names)] // The SyncResponse variant reflects the official gNMI field.
mod proto {
    tonic::include_proto!("gnmi");
}

type SendSubscribe = tokio::sync::mpsc::Sender<proto::SubscribeRequest>;
type SendSubscribeSlot = tokio::sync::Mutex<Option<SendSubscribe>>;

fn _verify_proto_types() {
    let _ = proto::CapabilityRequest {};
    let _ = proto::GetResponse::default();
    let _ = proto::Notification::default();
    let _ = proto::SetResponse::default();
    let _ = proto::SubscribeRequest::default();
    let _ = proto::SubscribeResponse::default();
    let _ = proto::Poll {};
    let _ = proto::Error::default();
    let _ = proto::subscribe_request::Request::Poll(proto::Poll {});
    let _ = proto::subscribe_response::Response::SyncResponse(true);
}

fn protocol_error(reason: &str) -> TestkitError {
    TestkitError::Protocol {
        reason: reason.to_string(),
    }
}

fn configuration_error(reason: &str) -> TestkitError {
    TestkitError::Configuration {
        reason: reason.to_string(),
    }
}

fn status_local_argument(message: &str) -> TestkitError {
    TestkitError::Status {
        code: codes_grpc::INVALID_ARGUMENT,
        message: message.to_string(),
        set_results: Vec::new(),
    }
}

fn parse_element(text: &str) -> Result<ControlItem, TestkitError> {
    let mut name = String::new();
    let mut keys = BTreeMap::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '[' => {
                let mut content = String::new();
                let mut closed = false;
                while let Some(x) = chars.next() {
                    if x == '\\' {
                        content.push(
                            chars.next().ok_or_else(|| {
                                protocol_error("échappement final dans une clé")
                            })?,
                        );
                    } else if x == ']' {
                        closed = true;
                        break;
                    } else {
                        content.push(x);
                    }
                }
                if !closed {
                    return Err(protocol_error("crochet de clé non fermé"));
                }
                let (k, v) = content
                    .split_once('=')
                    .ok_or_else(|| protocol_error("clé sans séparateur égal"))?;
                if k.is_empty()
                    || v.is_empty()
                    || keys.insert(k.to_string(), v.to_string()).is_some()
                {
                    return Err(protocol_error("clé vide ou répétée"));
                }
            }
            ']' => return Err(protocol_error("crochet fermant inattendu")),
            _ => name.push(c),
        }
    }
    if name.is_empty() {
        return Err(protocol_error("nom d'élément vide"));
    }
    Ok(ControlItem { name, keys })
}

// ---------------------------------------------------------------------------
// Errors and gRPC codes
// ---------------------------------------------------------------------------

/// Error of the gNMI simulator, of its control client and of the conformance kit.
///
/// Typed with `thiserror`, `Clone + PartialEq + Eq`, **without secrets**: no password, no private key, no configuration
/// content enters a message. The enumeration is `non_exhaustive` (new causes will arrive with the
/// following milestones).
///
/// ```
/// use nos_testkit::sim_gnmi::TestkitError;
/// let e = TestkitError::Status { code: 5, message: "absent".into(), set_results: vec![] };
/// assert!(e.to_string().contains('5'));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TestkitError {
    /// Inconsistent configuration (before any start-up or any network call).
    #[error("configuration invalide : {reason}")]
    Configuration {
        /// What is inconsistent.
        reason: String,
    },
    /// The listen address could not be opened.
    #[error("écoute impossible sur {address} : {reason}")]
    Listen {
        /// The requested address.
        address: SocketAddr,
        /// Cause (text of the system error).
        reason: String,
    },
    /// Certificate, key or TLS negotiation refused.
    #[error("TLS : {reason}")]
    Tls {
        /// Cause, without any key material.
        reason: String,
    },
    /// TCP connection or gRPC channel cut, refused or unusable.
    #[error("transport : {reason}")]
    Transport {
        /// Cause.
        reason: String,
    },
    /// The call ended with a gRPC error status. The code is kept as is.
    #[error("statut gRPC {code} : {message}")]
    Status {
        /// gRPC code (0 to 16; any other number is kept as is).
        code: i32,
        /// Message from the device, cleaned and bounded to 512 characters.
        message: String,
        /// Results per operation when the device gives them as details of a `Set` in failure
        /// (empty otherwise: never an invented rank).
        set_results: Vec<ControlOperationResult>,
    },
    /// No response within the timeout.
    #[error("délai dépassé : {operation}")]
    TimeoutExceeded {
        /// Operation: `connection`, `capabilities`, `get`, `set`, `subscribe`, `rest`, `cli`...
        operation: String,
    },
    /// Response or message unreadable (protobuf, JSON, YAML) or out of limits.
    #[error("réponse illisible : {reason}")]
    Protocol {
        /// Cause.
        reason: String,
    },
    /// Configuration test fragment refused.
    #[error("fragment {file} : {reason}")]
    Fragment {
        /// File of the fragment (path relative to the profile).
        file: String,
        /// Cause.
        reason: String,
    },
    /// Profile unreadable or refused by the kit.
    #[error("profil {path} : {reason}")]
    Profile {
        /// Path of the profile.
        path: String,
        /// Cause.
        reason: String,
    },
    /// Profile registry unreadable or not writable.
    #[error("registre {path} : {reason}")]
    Registry {
        /// Path of the registry.
        path: String,
        /// Cause.
        reason: String,
    },
    /// Human signature missing, inconsistent or refused.
    #[error("signature humaine : {reason}")]
    Signature {
        /// Cause.
        reason: String,
    },
    /// Input-output error on a file.
    #[error("e/s {path} : {reason}")]
    Io {
        /// Path of the file.
        path: String,
        /// Cause (text of the system error).
        reason: String,
    },
    /// Unexpected internal error (a bug in the simulator or the kit, not in the device).
    #[error("erreur interne : {reason}")]
    Internal {
        /// Description.
        reason: String,
    },
}

/// Canonical gRPC status codes (`gNMI-spec-2.5-MUST-1`). Constants specific to the testkit: no
/// dependency on `nos-connect`.
pub mod codes_grpc {
    /// `OK`.
    pub const OK: i32 = 0;
    /// `CANCELLED`.
    pub const CANCELLED: i32 = 1;
    /// `UNKNOWN`.
    pub const UNKNOWN: i32 = 2;
    /// `INVALID_ARGUMENT`.
    pub const INVALID_ARGUMENT: i32 = 3;
    /// `DEADLINE_EXCEEDED`.
    pub const DEADLINE_EXCEEDED: i32 = 4;
    /// `NOT_FOUND`.
    pub const NOT_FOUND: i32 = 5;
    /// `ALREADY_EXISTS`.
    pub const ALREADY_EXISTS: i32 = 6;
    /// `PERMISSION_DENIED`.
    pub const PERMISSION_DENIED: i32 = 7;
    /// `RESOURCE_EXHAUSTED`.
    pub const RESOURCE_EXHAUSTED: i32 = 8;
    /// `FAILED_PRECONDITION`.
    pub const FAILED_PRECONDITION: i32 = 9;
    /// `ABORTED`.
    pub const ABORTED: i32 = 10;
    /// `OUT_OF_RANGE`.
    pub const OUT_OF_RANGE: i32 = 11;
    /// `UNIMPLEMENTED`.
    pub const UNIMPLEMENTED: i32 = 12;
    /// `INTERNAL`.
    pub const INTERNAL: i32 = 13;
    /// `UNAVAILABLE`.
    pub const UNAVAILABLE: i32 = 14;
    /// `DATA_LOSS`.
    pub const DATA_LOSS: i32 = 15;
    /// `UNAUTHENTICATED`.
    pub const UNAUTHENTICATED: i32 = 16;
}

/// Name of a gRPC code (`"NOT_FOUND"`), or `"UNKNOWN"` for a number outside 0 to 16.
///
/// ```
/// use nos_testkit::sim_gnmi::{codes_grpc, grpc_code_name};
/// assert_eq!(grpc_code_name(codes_grpc::NOT_FOUND), "NOT_FOUND");
/// assert_eq!(grpc_code_name(99), "INCONNU");
/// ```
pub fn grpc_code_name(code: i32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "INCONNU",
    }
}

/// Boxed future `Send` of a testkit operation (keeps the object-safe access traits without
/// any extra dependency).
pub type FutureKit<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, TestkitError>> + Send + 'a>>;

/// Secret of the testkit (test password). `Debug` never shows the value; no method
/// writes the value to a log, a report or an error.
///
/// ```
/// use nos_testkit::sim_gnmi::SecretGnmi;
/// let s = SecretGnmi::new("valeur-de-test");
/// assert!(!format!("{s:?}").contains("valeur-de-test"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SecretGnmi(String);

impl SecretGnmi {
    /// Wraps a secret value.
    pub fn new(value: impl Into<String>) -> SecretGnmi {
        SecretGnmi(value.into())
    }

    /// The value, to send it to the device or to compare it. To **never** be logged.
    pub fn value(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretGnmi(***)")
    }
}

// ---------------------------------------------------------------------------
// Paths, values, control messages (types specific to the testkit)
// ---------------------------------------------------------------------------

/// A `PathElem`: name and keys (`gNMI-spec-2.2.2-MUST-1`).
///
/// The fields are public **on purpose**: the control client must be able to build an
/// invalid path (empty name, key without name) to test a device (`r06`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlItem {
    /// Node name (local, without module; a token `*` or `...` is a wildcard).
    pub name: String,
    /// Keys of the list entry: key name to text value.
    pub keys: BTreeMap<String, String>,
}

/// A gNMI path: optional origin and list of `PathElem` (the root is an empty list).
///
/// `Display`: `[origin:]/a/b[k=v]`; the characters `\`, `]` and `/` of a key value are preceded by
/// `\`; the root is written `/`; an origin that is absent, empty or `native` is
/// **omitted** (as `GnmiOrigin::Native` of `nos-connect`); keys are written in alphabetical order of
/// their name (the `BTreeMap` of `nos-connect`, key `.` for a leaf-list entry). It is the
/// same text as the plan displayed by `nos-connect`, but **the kit never compares the
/// text**: it compares paths **structurally** ([`ControlPath::equivalent`]).
///
/// **Qualified names**: for origin `rfc7951`, the name of an element is qualified by the **module name**
/// at the first step and at each module change (`ietf-interfaces:interfaces`); for `openconfig` and for the native origin,
/// the name is **local**, without module (WP501, 2.1).
///
/// ```
/// use nos_testkit::sim_gnmi::{ControlPath, ControlItem};
/// let mut keys = std::collections::BTreeMap::new();
/// keys.insert("name".to_string(), "eth1".to_string());
/// let path = ControlPath {
///     origin: Some("openconfig".into()),
///     elements: vec![
///         ControlItem { name: "interfaces".into(), keys: Default::default() },
///         ControlItem { name: "interface".into(), keys },
///     ],
/// };
/// assert_eq!(path.to_string(), "openconfig:/interfaces/interface[name=eth1]");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlPath {
    /// Origin (`openconfig`, `rfc7951`, or another); `None` or empty text: no origin.
    pub origin: Option<String>,
    /// Elements, from the root to the targeted node.
    pub elements: Vec<ControlItem>,
}

impl ControlPath {
    /// **Structural** equality: same elements (name, keys) in the same order, and equivalent
    /// origins (`None`, `""` and `native` designate the same origin). Does not compare the text.
    ///
    /// ```
    /// use nos_testkit::sim_gnmi::ControlPath;
    /// let a = ControlPath { origin: Some("native".into()), elements: vec![] };
    /// let b = ControlPath { origin: None, elements: vec![] };
    /// assert!(a.equivalent(&b));
    /// ```
    pub fn equivalent(&self, other: &ControlPath) -> bool {
        fn origin(c: &ControlPath) -> &str {
            match c.origin.as_deref() {
                Some("native") | None => "",
                Some(o) => o,
            }
        }
        origin(self) == origin(other) && self.elements == other.elements
    }

    /// Parses the text `[origin:]/a/b[k=v]` (same escaping rules as `Display`).
    ///
    /// The wildcards `*` and `...` are recognized. A text that cannot be parsed (unclosed
    /// bracket, empty element, trailing escape) returns [`TestkitError::Protocol`]; never panics.
    ///
    /// ```no_run
    /// use nos_testkit::sim_gnmi::ControlPath;
    /// let c = ControlPath::parse("/interfaces/interface[name=eth1]/config")?;
    /// assert_eq!(c.elements.len(), 3);
    /// # Ok::<(), nos_testkit::sim_gnmi::TestkitError>(())
    /// ```
    pub fn parse(text: &str) -> Result<ControlPath, TestkitError> {
        let (origin, path) = match text.find(':') {
            Some(i) if !text[..i].contains('/') => (Some(text[..i].to_string()), &text[i + 1..]),
            _ => (None, text),
        };
        if path == "/" {
            return Ok(ControlPath {
                origin,
                elements: Vec::new(),
            });
        }
        let path = path.strip_prefix('/').unwrap_or(path);
        let mut elements = Vec::new();
        let mut current = String::new();
        let chars = path.chars();
        let mut in_key = false;
        let mut escaped = false;
        for c in chars {
            if c == '\\' && !in_key {
                return Err(protocol_error(
                    "échappement permis seulement dans une clé",
                ));
            }
            if c == '\\' && in_key && !escaped {
                current.push(c);
                escaped = true;
                continue;
            }
            if c == '[' && !escaped {
                in_key = true;
            }
            if c == ']' && !escaped {
                in_key = false;
            }
            if c == '/' && !in_key {
                if !current.is_empty() {
                    elements.push(parse_element(&current)?);
                    current.clear();
                } else {
                    return Err(protocol_error("élément vide dans le chemin"));
                }
            } else {
                current.push(c);
            }
            escaped = false;
        }
        if !current.is_empty() {
            elements.push(parse_element(&current)?);
        } else {
            return Err(protocol_error("chemin terminé par un élément vide"));
        }
        if elements
            .iter()
            .any(|e| e.name.is_empty() || e.keys.iter().any(|(k, v)| k.is_empty() || v.is_empty()))
        {
            return Err(protocol_error("nom ou clé vide dans le chemin"));
        }
        Ok(ControlPath { origin, elements })
    }
}

impl fmt::Display for ControlPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(origin) = self
            .origin
            .as_deref()
            .filter(|o| !o.is_empty() && *o != "native")
        {
            write!(f, "{origin}:")?;
        }
        if self.elements.is_empty() {
            return f.write_str("/");
        }
        for element in &self.elements {
            write!(f, "/{}", element.name)?;
            for (key, value) in &element.keys {
                f.write_str("[")?;
                f.write_str(key)?;
                f.write_str("=")?;
                for c in value.chars() {
                    if matches!(c, '\\' | ']' | '/') {
                        f.write_str("\\")?;
                    }
                    write!(f, "{c}")?;
                }
                f.write_str("]")?;
            }
        }
        Ok(())
    }
}

/// Prefix of a request or of a notification (`gNMI-spec-2.4.1-MUST-1`, `2.7-MUST-2`).
///
/// `target` (`target`) is only allowed in the prefix (`gNMI-spec-2.2.2.1-MUST-1`). An origin
/// both in the prefix and in a path is a `INVALID_ARGUMENT` error.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlPrefix {
    /// Common origin of the message paths.
    pub origin: Option<String>,
    /// Target name (`target`).
    pub target: Option<String>,
    /// Elements of the prefix.
    pub elements: Vec<ControlItem>,
}

impl ControlPrefix {
    /// Absolute path: elements of the prefix then those of `path`; the origin is that of the
    /// path, otherwise that of the prefix.
    ///
    /// ```
    /// use nos_testkit::sim_gnmi::{ControlPath, ControlItem, ControlPrefix};
    /// let el = |n: &str| ControlItem { name: n.into(), keys: Default::default() };
    /// let path_prefix = ControlPrefix { elements: vec![el("a")], ..Default::default() };
    /// let path = ControlPath { origin: None, elements: vec![el("b")] };
    /// assert_eq!(path_prefix.concatenate(&path).to_string(), "/a/b");
    /// ```
    pub fn concatenate(&self, path: &ControlPath) -> ControlPath {
        let mut elements = self.elements.clone();
        elements.extend(path.elements.iter().cloned());
        let origin = path
            .origin
            .as_deref()
            .filter(|o| !o.is_empty() && *o != "native")
            .or_else(|| {
                self.origin
                    .as_deref()
                    .filter(|o| !o.is_empty() && *o != "native")
            })
            .map(str::to_owned);
        ControlPath { origin, elements }
    }
}

/// Encoding of a value (`gNMI-spec-2.3.1`). Numeric protocol values: `Json` 0,
/// `Bytes` 1, `Proto` 2, `Ascii` 3, `JsonIetf` 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ControlEncoding {
    /// `JSON` (0): valid JSON only.
    #[default]
    Json,
    /// `BYTES` (1).
    Bytes,
    /// `PROTO` (2).
    Proto,
    /// `ASCII` (3).
    Ascii,
    /// `JSON_IETF` (4): JSON of RFC 7951.
    JsonIetf,
}

/// Typed value of an update (`TypedValue`, exactly one form: `2.2.3-MUST-2`).
///
/// `Debug` only shows the form and the size (a
/// value is configuration, never logged).
///
/// ```
/// use nos_testkit::sim_gnmi::ControlValue;
/// let v = ControlValue::json_ietf(&serde_json::json!(9000));
/// assert_eq!(format!("{v:?}"), "ValeurControle::JsonIetf(4 octets)");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ControlValue {
    /// Bytes `json_ietf_val` (not necessarily valid JSON: a corrupted payload can be sent).
    JsonIetf(Vec<u8>),
    /// Bytes `json_val`.
    Json(Vec<u8>),
    /// `string_val`.
    Text(String),
    /// `int_val`.
    Integer(i64),
    /// `uint_val`.
    UnsignedInteger(u64),
    /// `bool_val`.
    Boolean(bool),
}

impl ControlValue {
    /// Value `JSON_IETF` from an already-built JSON (compact serialization; a `serde_json::Value` value
    /// cannot fail to be written).
    pub fn json_ietf(value: &Value) -> ControlValue {
        ControlValue::JsonIetf(serde_json::to_vec(value).unwrap_or_default())
    }

    /// The value in RFC 7951 JSON: decodes `JsonIetf` and `Json`; converts the
    /// scalars: `Text` to a string, `Boolean` to a boolean, `Integer` and `UnsignedInteger` to a
    /// **decimal string** (RFC 7951, 6.1: 64-bit integers, `int64` and
    /// `uint64`, are strings in `JSON_IETF`). A scalar is used to write a
    /// **leaf**: on a container or a list, the simulator refuses
    /// (`INVALID_ARGUMENT`). Returns [`TestkitError::Protocol`] if the payload is not valid JSON.
    pub fn to_json(&self) -> Result<Value, TestkitError> {
        let value = match self {
            ControlValue::JsonIetf(b) | ControlValue::Json(b) => {
                serde_json::from_slice(b).map_err(|_| protocol_error("charge JSON invalide"))?
            }
            ControlValue::Text(t) => Value::String(t.clone()),
            ControlValue::Boolean(b) => Value::Bool(*b),
            ControlValue::Integer(n) => Value::String(n.to_string()),
            ControlValue::UnsignedInteger(n) => Value::String(n.to_string()),
        };
        Ok(value)
    }
}

impl fmt::Debug for ControlValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlValue::JsonIetf(o) => {
                write!(f, "ValeurControle::JsonIetf({} octets)", o.len())
            }
            ControlValue::Json(o) => write!(f, "ValeurControle::Json({} octets)", o.len()),
            ControlValue::Text(t) => write!(f, "ValeurControle::Texte({} octets)", t.len()),
            ControlValue::Integer(_) => f.write_str("ValeurControle::Entier"),
            ControlValue::UnsignedInteger(_) => f.write_str("ValeurControle::EntierNonSigne"),
            ControlValue::Boolean(_) => f.write_str("ValeurControle::Booleen"),
        }
    }
}

/// A path and its value (`Update`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateControl {
    /// Path (relative to the prefix of the message).
    pub path: ControlPath,
    /// Value.
    pub value: ControlValue,
}

/// A notification (`Notification`): of a `Get`, of a `Subscribe`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlNotification {
    /// Instant of the snapshot, in nanoseconds since the Unix epoch.
    pub timestamp_ns: i64,
    /// Prefix of the notification.
    pub path_prefix: Option<ControlPrefix>,
    /// Values.
    pub updates: Vec<UpdateControl>,
    /// Deleted paths.
    pub deletions: Vec<ControlPath>,
}

/// Version of an announced YANG model (`ModelData`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModelControl {
    /// Module name.
    pub name: String,
    /// Organization.
    pub organization: String,
    /// Version (revision).
    pub version: String,
}

/// Response to `Capabilities` (`gNMI-spec-3.2.2-MUST-1`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlCapabilities {
    /// gNMI version (semantic version, text).
    pub version_gnmi: String,
    /// Announced encodings; an unknown numeric value is ignored.
    pub encodings: Vec<ControlEncoding>,
    /// Announced models.
    pub models: Vec<ModelControl>,
}

/// Data type requested from `Get` (`gNMI-spec-3.3.1-MUST-4`, `-MUST-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ControlDataType {
    /// `ALL`: configuration, state and operational (protocol default value).
    #[default]
    All,
    /// `CONFIG`.
    Config,
    /// `STATE`.
    State,
    /// `OPERATIONAL`.
    Operational,
}

/// `Get` request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetRequest {
    /// Common prefix.
    pub path_prefix: Option<ControlPrefix>,
    /// Requested paths (one notification per path: `gNMI-spec-3.3.2-MUST-1`).
    pub paths: Vec<ControlPath>,
    /// Data type.
    pub data_type: ControlDataType,
    /// Requested encoding; `Json` by default (`gNMI-spec-3.3.1-MUST-2`).
    pub encoding: ControlEncoding,
}

/// Response to `Get`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetControlResponse {
    /// One notification per requested path, in request order.
    pub notifications: Vec<ControlNotification>,
}

/// `Set` request: the field order is the application order, `delete`, `replace`, `update`
/// (`gNMI-spec-3.4-MUST-1`).
///
/// ```
/// use nos_testkit::sim_gnmi::SetRequest;
/// assert!(SetRequest::default().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SetRequest {
    /// Common prefix.
    pub path_prefix: Option<ControlPrefix>,
    /// Deletions, in request order.
    pub deletions: Vec<ControlPath>,
    /// Replacements.
    pub replacements: Vec<UpdateControl>,
    /// Updates.
    pub updates: Vec<UpdateControl>,
}

impl SetRequest {
    /// True when the request carries no operation.
    pub fn is_empty(&self) -> bool {
        self.deletions.is_empty()
            && self.replacements.is_empty()
            && self.updates.is_empty()
    }

    /// One line per operation, in application order: `delete <path>`, `replace <path> <JSON>`, `update <path> <JSON>`. The
    /// path is the **absolute** path (prefix concatenated). The JSON is
    /// compact, object keys sorted. Same form as the plan displayed by
    /// `nos-connect`; the kit nevertheless compares the **decoded JSON**, not the
    /// text (see `conformance::plan_equal_request`). A non-JSON value is written `<bytes N>`.
    ///
    /// ```no_run
    /// # fn f(request: &nos_testkit::sim_gnmi::SetRequest) {
    /// for line in request.describe().lines() {
    ///     println!("{ligne}");
    /// }
    /// # }
    /// ```
    pub fn describe(&self) -> String {
        let mut lines = Vec::new();
        let mut push = |kind: &str, path: &ControlPath, value: Option<&ControlValue>| {
            let mut line = format!(
                "{kind} {}",
                self.path_prefix
                    .as_ref()
                    .map(|p| p.concatenate(path))
                    .unwrap_or_else(|| path.clone())
            );
            if let Some(v) = value {
                match v.to_json() {
                    Ok(j) => line.push_str(&format!(
                        " {}",
                        serde_json::to_string(&j).unwrap_or_default()
                    )),
                    Err(_) => {
                        let size = match v {
                            ControlValue::JsonIetf(o) | ControlValue::Json(o) => o.len(),
                            ControlValue::Text(t) => t.len(),
                            _ => 0,
                        };
                        line.push_str(&format!(" <octets {size}>"));
                    }
                }
            }
            lines.push(line);
        };
        for c in &self.deletions {
            push("delete", c, None);
        }
        for u in &self.replacements {
            push("replace", &u.path, Some(&u.value));
        }
        for u in &self.updates {
            push("update", &u.path, Some(&u.value));
        }
        lines.join("\n")
    }
}

/// Operation of a `Set` in a response (`UpdateResult.op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SetControlOperation {
    /// `DELETE`.
    Delete,
    /// `REPLACE`.
    Replace,
    /// `UPDATE`.
    Update,
}

/// Result of an operation (`UpdateResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlOperationResult {
    /// Path of the operation.
    pub path: ControlPath,
    /// Kind of operation.
    pub operation: SetControlOperation,
    /// gRPC code of the result (0: success; 10 `ABORTED` for the non-faulty operations of a
    /// failed transaction: `gNMI-spec-3.4.7-MUST-2`).
    pub code: i32,
    /// Message of the result (empty if successful).
    pub message: String,
}

/// Response to a successful `Set`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SetControlResponse {
    /// Prefix of the response.
    pub path_prefix: Option<ControlPrefix>,
    /// Instant of the application, in nanoseconds.
    pub timestamp_ns: i64,
    /// One result per operation, in application order.
    pub results: Vec<ControlOperationResult>,
}

/// Mode of a subscription (`SubscriptionList.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SubscriptionMode {
    /// `STREAM` (protocol default value: `gNMI-spec-3.5.1.2-MUST-2`).
    #[default]
    Stream,
    /// `ONCE`: current state, then `sync_response`, then end of the RPC.
    Once,
    /// `POLL`: one response per `Poll` message.
    Poll,
}

/// Mode of a subscription `STREAM` (`Subscription.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FlowMode {
    /// `TARGET_DEFINED`: `ON_CHANGE` for the configuration, `SAMPLE` for the state.
    #[default]
    ChosenByTarget,
    /// `ON_CHANGE`: one notification at each change.
    OnChange,
    /// `SAMPLE`: one notification at each interval.
    Sample,
}

/// A subscription (`Subscription`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlSubscription {
    /// Path (relative to the prefix).
    pub path: ControlPath,
    /// Mode of the stream.
    pub mode: FlowMode,
    /// Sampling interval, in nanoseconds (0: the target's minimum).
    pub interval_ns: u64,
    /// Do not send a sample that is unchanged.
    pub delete_redundant: bool,
    /// Heartbeat: send even without change after this duration, in nanoseconds (0: none).
    pub heartbeat_ns: u64,
}

/// `Subscribe` request (`SubscriptionList` message).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubscribeRequest {
    /// Common prefix.
    pub path_prefix: Option<ControlPrefix>,
    /// Subscriptions: **non-empty** list (`gNMI-spec-3.5.1.2-MUST-1`).
    pub subscriptions: Vec<ControlSubscription>,
    /// Mode of the list.
    pub mode: SubscriptionMode,
    /// Only the changes (`updates_only`: `gNMI-spec-3.5.1.2-MUST-3`).
    pub changes_only: bool,
    /// Encoding of the values.
    pub encoding: ControlEncoding,
}

/// What a `Subscribe` stream brings to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscribeEvent {
    /// One notification.
    Notification(ControlNotification),
    /// `sync_response`: the initial state is fully sent.
    SyncTerminated,
}

// ---------------------------------------------------------------------------
// Test TLS
// ---------------------------------------------------------------------------

/// Options of the test certificate generated by [`FixtureTls::generate`].
///
/// ```
/// use nos_testkit::sim_gnmi::OptionsFixtureTls;
/// let o = OptionsFixtureTls::by_default();
/// assert!(o.names.iter().any(|n| n == "localhost"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsFixtureTls {
    /// Alternative names of the subject: DNS names or IP addresses (text).
    pub names: Vec<String>,
    /// Start of validity: number of days **before** now (negative: in the future).
    pub days_before: i64,
    /// End of validity: number of days **after** now (negative: already expired).
    pub days_after: i64,
}

impl OptionsFixtureTls {
    /// Names `localhost` and `127.0.0.1`, valid from the day before until 30 days from now.
    pub fn by_default() -> OptionsFixtureTls {
        OptionsFixtureTls {
            names: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            days_before: 1,
            days_after: 30,
        }
    }

    /// Like `by_default`, but already **expired** (end of validity yesterday).
    pub fn expired() -> OptionsFixtureTls {
        OptionsFixtureTls {
            days_before: 10,
            days_after: -1,
            ..OptionsFixtureTls::by_default()
        }
    }
}

/// TLS identity of a simulated server: certificate chain and private key, in PEM.
///
/// `Debug` does not show the key (`SecretGnmi`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTlsIdentity {
    /// Server certificate then intermediates if any, PEM.
    pub chain_pem: String,
    /// Private key (PKCS#8), PEM.
    pub private_key_pem: SecretGnmi,
    /// Authorities that sign the **client** certificates (mutual TLS), PEM; `None`: no mutual TLS.
    pub client_pem_authorities: Option<String>,
    /// Requires a client certificate (no effect if `client_pem_authorities` is `None`).
    pub client_requires: bool,
}

/// Test TLS material generated **in memory**: an authority and a server certificate signed by it.
///
/// Nothing is written to disk. The keys are only for the test, never leave a report and
/// are generated solely for isolated test execution (`BRIEF-SEC-5`). Generating requires `rcgen` in
/// `[dependencies]` of `nos-testkit` (today only in `[dev-dependencies]`: to be adjusted
/// by WP528, see the report of WP502).
///
/// ```no_run
/// use nos_testkit::sim_gnmi::{FixtureTls, OptionsFixtureTls};
/// let f = FixtureTls::generate(&OptionsFixtureTls::by_default())?;
/// assert_eq!(f.fingerprint_sha256.len(), 64);
/// # Ok::<(), nos_testkit::sim_gnmi::TestkitError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureTls {
    /// Test authority, PEM: the trust anchor of the client.
    pub pem_authority: String,
    /// Server certificate, PEM.
    pub certificate_pem: String,
    /// Server private key, PEM.
    pub private_key_pem: SecretGnmi,
    /// SHA-256 fingerprint of the server certificate (DER), 64 lowercase hexadecimal digits.
    pub fingerprint_sha256: String,
}

impl FixtureTls {
    /// Generates the authority and the server certificate.
    ///
    /// Errors: [`TestkitError::Tls`] (invalid name, generation impossible),
    /// [`TestkitError::Configuration`] (no name).
    pub fn generate(options: &OptionsFixtureTls) -> Result<FixtureTls, TestkitError> {
        use rcgen::{CertificateParams, CertifiedIssuer, IsCa, KeyPair};
        use sha2::{Digest, Sha256};
        use std::time::{SystemTime, UNIX_EPOCH};

        if options.names.is_empty() {
            return Err(configuration_error("la fixture TLS exige au moins un nom"));
        }
        let now =
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| TestkitError::Tls {
                    reason: "horloge système antérieure à Unix".into(),
                })?;
        let base = rcgen::date_time_ymd(1970, 1, 1);
        let now = base + now;
        let date = |days: i64| -> Result<_, TestkitError> {
            let seconds =
                days
                    .unsigned_abs()
                    .checked_mul(86_400)
                    .ok_or_else(|| TestkitError::Tls {
                        reason: "validité TLS hors limites".into(),
                    })?;
            let delta = std::time::Duration::from_secs(seconds);
            Ok(if days < 0 {
                now - delta
            } else {
                now + delta
            })
        };
        let ca_key = KeyPair::generate().map_err(|_| TestkitError::Tls {
            reason: "génération de la clé de l'autorité impossible".into(),
        })?;
        let mut ca_params =
            CertificateParams::new(Vec::<String>::new()).map_err(|_| TestkitError::Tls {
                reason: "paramètres de l'autorité invalides".into(),
            })?;
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        ca_params.not_before = date(-1)?;
        ca_params.not_after = date(365)?;
        let ca =
            CertifiedIssuer::self_signed(ca_params, ca_key).map_err(|_| TestkitError::Tls {
                reason: "génération de l'autorité impossible".into(),
            })?;
        let server_key = KeyPair::generate().map_err(|_| TestkitError::Tls {
            reason: "génération de la clé serveur impossible".into(),
        })?;
        let mut server_params =
            CertificateParams::new(options.names.clone()).map_err(|_| TestkitError::Tls {
                reason: "nom alternatif TLS invalide".into(),
            })?;
        server_params.not_before = date(-options.days_before)?;
        server_params.not_after = date(options.days_after)?;
        server_params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let server = server_params
            .signed_by(&server_key, &ca)
            .map_err(|_| TestkitError::Tls {
                reason: "signature du certificat serveur impossible".into(),
            })?;
        let fingerprint_sha256 = Sha256::digest(server.der().as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        Ok(FixtureTls {
            pem_authority: ca.pem(),
            certificate_pem: server.pem(),
            private_key_pem: SecretGnmi::new(server_key.serialize_pem()),
            fingerprint_sha256,
        })
    }

    /// The TLS identity to give to [`ConfigGnmiSimulator::new_value`] (without mutual TLS).
    pub fn identity_server(&self) -> ServerTlsIdentity {
        ServerTlsIdentity {
            chain_pem: self.certificate_pem.clone(),
            private_key_pem: self.private_key_pem.clone(),
            client_pem_authorities: None,
            client_requires: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Simulator configuration
// ---------------------------------------------------------------------------

/// An accepted identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnmiIdentifier {
    /// User name (`username` metadata).
    pub user: String,
    /// Password (`password` metadata).
    pub password: SecretGnmi,
}

/// Call authentication (`username` and `password` metadata: `gNMI-spec-3.1-MUST-3`).
///
/// TLS encryption is **always** required; this only governs the identification of calls.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum GnmiAuthentication {
    /// No call authentication (TLS remains required).
    #[default]
    NoneEntry,
    /// Accepted identifiers. A call without metadata or with an unknown pair: `UNAUTHENTICATED`
    /// (16), without saying which of the two fields is wrong. Constant-time comparison.
    Credentials(Vec<GnmiIdentifier>),
}

/// Type of a leaf of the light schema (used to refuse an invalid value: `s06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafType {
    /// Text, with optional maximum length (in characters).
    Chain {
        /// Maximum length.
        max_length: Option<usize>,
    },
    /// 32-bit integer at most, within `[min, max]`: JSON number in `JSON_IETF`.
    Integer {
        /// Lower bound.
        min: i64,
        /// Upper bound.
        max: i64,
    },
    /// 64-bit integer (`int64` or `uint64`), within `[min, max]`: **decimal string** in
    /// `JSON_IETF` (RFC 7951, 6.1); a JSON number is refused (`INVALID_ARGUMENT`). The store keeps it
    /// as a string.
    Entier64 {
        /// Lower bound.
        min: i64,
        /// Upper bound.
        max: i64,
    },
    /// Boolean.
    Boolean,
    /// Enumeration: allowed values.
    Enumeration(Vec<String>),
    /// Any scalar JSON value is accepted.
    Free,
}

/// A list of the light schema: its keys, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedList {
    /// Path pattern **without keys** (`/interfaces/interface`).
    pub path: String,
    /// Names of the keys. An entry is a JSON object of an array; these leaves are part of it.
    pub keys: Vec<String>,
}

/// A leaf of the light schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedLeaf {
    /// Path pattern **without keys** (`/interfaces/interface/config/mtu`).
    pub path: String,
    /// Type of the value.
    pub leaf_type: LeafType,
    /// `true`: configuration data; `false`: state data (refused on write, excluded from
    /// `Get` with the type `CONFIG`).
    pub config: bool,
}

/// Light schema of an origin: lists and leaves. Without schema (empty), the simulator accepts any
/// path and any JSON value (except the limits).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LightGnmiSchema {
    /// Lists.
    pub lists: Vec<SimulatedList>,
    /// Typed leaves.
    pub leaves: Vec<SimulatedLeaf>,
}

/// Mode of the simulator's data store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ModeDatastore {
    /// A single tree per origin; `Set` changes it immediately (as `running` of a device
    /// gNMI does). The state leaves of the schema only change through the out-of-band interface.
    #[default]
    Standard,
    /// Like `Standard`, and the written configuration is also read as state (`CONFIG` and `STATE`
    /// see the same value).
    ReflectedState,
    /// Read-only device: any `Set` returns `PERMISSION_DENIED` (7), nothing is applied.
    ReadOnly,
}

/// Imitated device peculiarities (no brand-specific
/// peculiarity hard-coded: it is configuration).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GnmiQuirks {
    /// Refuses (`INVALID_ARGUMENT`) any path without origin, neither in the prefix nor in the path
    /// (target "OpenConfig only": `b04`).
    pub origin_mandatory: bool,
    /// Details of a `Set` in failure: result per operation with rank
    /// and path, in a `google.rpc.Status` (see contract, 2.7). **`false` by default**:
    /// status only, without details (the client must then not
    /// invent a rank); some protocol peers omit them.
    pub details_set_precise: bool,
}

/// **Deliberate** defaults of the simulator, to prove that the conformance kit detects them
/// (negative checks of WP515T). All at `false` by default; **never** enabled outside the kit's test.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimulatedDefaults {
    /// `Set` non-atomic: the operations that precede the faulty operation remain applied
    /// (violates `gNMI-spec-3.4.3-MUST-1`; `KIT-08`).
    pub set_non_atomic: bool,
    /// Deletion of a list entry that leaves its sub-containers behind (`KIT-07`).
    pub incomplete_deletion: bool,
    /// Each `Get` returns the list entries in a different order (`KIT-05`).
    pub reading_reordered: bool,
}

/// When a gNMI fault is triggered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GnmiTrigger {
    /// On each occasion: each RPC, or each connection for the effect `RefuseConnection`.
    Always,
    /// After `n` normal RPCs (counter per simulator, all connections combined): the `n+1`-th
    /// triggers.
    AfterRequests(u64),
    /// On one RPC type.
    Rpc(RpcGnmi),
    /// On an RPC of which a path (prefix concatenated) matches the
    /// pattern. The pattern is a text path (`/interfaces/interface[name=eth1]/*`); `*` replaces an
    /// element or a whole key value. `rpc: None`: any RPC that carries paths.
    Path {
        /// Targeted RPC, or `None` for all.
        rpc: Option<RpcGnmi>,
        /// Path pattern.
        pattern: String,
    },
    /// After `n` accepted connections: the `n+1`-th triggers, at the moment of the connection.
    AfterConnections(u64),
}

/// What a gNMI fault does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GnmiEffect {
    /// Responds with this status **without applying anything** (the store is not modified).
    Status {
        /// Code gRPC.
        code: i32,
        /// Message.
        message: String,
    },
    /// For `Set`: **applies** the transaction, then responds with this error status instead of the
    /// response (**uncertain** result for the client: `UNAVAILABLE`, `DEADLINE_EXCEEDED`...).
    ///
    /// **Deliberate lie**: with a definitive refusal code (for example `INVALID_ARGUMENT`, 3),
    /// the simulator says "refused" while the change is applied. This is exactly the case where
    /// a client that trusts the WP501 3.1 table ("code 3: `Unchanged`") is wrong; it serves to
    /// prove that M4 re-reads the device before deciding. The log shows it
    /// (`SimulatedDecision::Status { applied_one: true }`).
    StatusAfterApplication {
        /// Code gRPC.
        code: i32,
        /// Message.
        message: String,
    },
    /// Closes the TCP connection without a clean close, before any processing.
    CutConnection,
    /// For `Set`: applies, then closes the connection before sending the response.
    CutAfterApply,
    /// Never responds, keeps the connection open (silence).
    Silent,
    /// Waits before processing the request.
    Timeout(Duration),
    /// Closes the TCP connection before the TLS handshake.
    RefuseConnection,
    /// For `Subscribe`: cuts the stream after `n` notifications have been sent.
    CutFlowAfter(usize),
}

/// A failure: trigger, effect, repetition (the [`Repetition`] of `sim_behaviors`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnmiFailure {
    /// When.
    pub trigger: GnmiTrigger,
    /// What.
    pub effect: GnmiEffect,
    /// How many times.
    pub repetition: Repetition,
}

/// Latency and failure settings. `Default`: neutral (no latency or failure).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GnmiBehaviors {
    /// Latency added before each response (the [`Latency`] of `sim_behaviors`).
    pub latency: Latency,
    /// Failures to inject; if several trigger together, the first in the list wins.
    pub outages: Vec<GnmiFailure>,
    /// Jitter seed.
    pub seed: u64,
}

/// Simulator limits, so that it withstands a malicious or fuzzed client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatorGnmiLimits {
    /// Maximum size of a received message, in bytes (checked **before** decoding). Default: 16 MiB.
    pub message_max: usize,
    /// Maximum number of paths or operations per request. Default: 1,024.
    pub max_paths: usize,
    /// Maximum depth of a JSON value. Default: 64.
    pub json_max_depth: usize,
    /// Simultaneous connections. Default: 64; beyond that, the connection is closed.
    pub max_connections: usize,
    /// Simultaneous `Subscribe` streams per connection. Default: 16; beyond that: `RESOURCE_EXHAUSTED`.
    pub flow_max: usize,
    /// Size of a stream's queue, in **bytes** of notifications. Default: 16 MiB;
    /// beyond that, the stream ends with `RESOURCE_EXHAUSTED`.
    pub queue_flow_bytes_max: usize,
    /// Size of the log, in **bytes** of kept messages. Default: 64 MiB;
    /// beyond that, the oldest entries are forgotten (so a single 16 MiB
    /// request does not fill memory dozens of times its size).
    pub log_max_bytes: usize,
    /// Maximum duration of the TLS handshake; beyond that the connection is closed. Default: 5 s.
    pub tls_handshake_timeout: Duration,
    /// Idle timeout for a connection with no open stream; beyond that it is closed. Default: 60 s.
    pub inactivity_timeout: Duration,
}

impl Default for SimulatorGnmiLimits {
    fn default() -> SimulatorGnmiLimits {
        SimulatorGnmiLimits {
            message_max: 16 * 1024 * 1024,
            max_paths: 1024,
            json_max_depth: 64,
            max_connections: 64,
            flow_max: 16,
            queue_flow_bytes_max: 16 * 1024 * 1024,
            log_max_bytes: 64 * 1024 * 1024,
            tls_handshake_timeout: Duration::from_secs(5),
            inactivity_timeout: Duration::from_secs(60),
        }
    }
}

/// Settings for `Subscribe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribeSettings {
    /// Minimum accepted sampling interval; below it, `INVALID_ARGUMENT`. Default: 10 ms
    /// (tests stay fast; external targets typically respond more slowly).
    pub interval_min: Duration,
    /// `ON_CHANGE` supported. `false`: a `ON_CHANGE` subscription returns `INVALID_ARGUMENT`.
    pub on_change: bool,
}

impl Default for SubscribeSettings {
    fn default() -> SubscribeSettings {
        SubscribeSettings {
            interval_min: Duration::from_millis(10),
            on_change: true,
        }
    }
}

/// Configuration of a gNMI simulator.
///
/// No `PartialEq`: see `ServerTlsIdentity`. Build with [`ConfigGnmiSimulator::new_value`]
/// then modify the fields.
///
/// ```no_run
/// use nos_testkit::sim_gnmi::{ConfigGnmiSimulator, FixtureTls, OptionsFixtureTls};
/// # fn f() -> Result<(), nos_testkit::sim_gnmi::TestkitError> {
/// let fixture = FixtureTls::generate(&OptionsFixtureTls::by_default())?;
/// let mut config = ConfigGnmiSimulator::new_value("eos-sim-1", fixture.identity_server());
/// config.quirks.origin_mandatory = true;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ConfigGnmiSimulator {
    /// Name of the simulator (logs, fleets).
    pub name: String,
    /// Listen address (port 0: chosen by the system). **Loopback only** (`127.0.0.1` or
    /// `[::1]`): `verify` refuses any other address unless `authorize_listen_outside_loopback`.
    pub listen: SocketAddr,
    /// Allows listening off loopback (distributed testbed). Default: `false`. The simulator has no defence
    /// against a hostile client beyond its limits: never expose it.
    pub authorize_listen_outside_loopback: bool,
    /// TLS identity of the server. There is **no** mode without TLS.
    pub tls: ServerTlsIdentity,
    /// Authentication of calls.
    pub authentication: GnmiAuthentication,
    /// Announced gNMI version.
    pub version_gnmi: String,
    /// Announced and accepted encodings. An encoding requested outside this list: `UNIMPLEMENTED`
    /// (`gNMI-spec-3.3.1-MUST-3`).
    pub encodings: Vec<ControlEncoding>,
    /// Models announced by `Capabilities` (target "vendor quirks": `c02`).
    pub models: Vec<ModelControl>,
    /// Origin used when the path does not carry one (empty text: `native`).
    pub origin_by_default: String,
    /// Light schemas, per origin (empty key: no origin).
    pub schemas: BTreeMap<String, LightGnmiSchema>,
    /// Initial data, per origin: an RFC 7951 JSON object with **local** names (no module);
    /// a list is an array of objects that carry their keys.
    pub data_initial: BTreeMap<String, Value>,
    /// Store mode.
    pub mode_datastore: ModeDatastore,
    /// Device quirks.
    pub quirks: GnmiQuirks,
    /// Deliberate defaults (kit tests only).
    pub defaults: SimulatedDefaults,
    /// Latency and failures.
    pub behaviors: GnmiBehaviors,
    /// Settings of `Subscribe`.
    pub subscribe: SubscribeSettings,
    /// Limits.
    pub limits: SimulatorGnmiLimits,
    /// Fixed timestamp in nanoseconds (`None`: system clock): for deterministic tests.
    pub timestamp_fixed_ns: Option<i64>,
    /// Keeps the request log. Default: `true`.
    pub write_log: bool,
}

impl ConfigGnmiSimulator {
    /// Default configuration: listens on `127.0.0.1:0`, no call authentication, gNMI
    /// `0.10.0`, encodings `JSON_IETF` and `JSON`, no model, no data, `Standard`, no quirk or default,
    /// neutral behaviours, log active.
    ///
    /// ```no_run
    /// use nos_testkit::sim_gnmi::{ConfigGnmiSimulator, FixtureTls, OptionsFixtureTls};
    /// # fn f() -> Result<(), nos_testkit::sim_gnmi::TestkitError> {
    /// let fixture = FixtureTls::generate(&OptionsFixtureTls::by_default())?;
    /// let config = ConfigGnmiSimulator::new_value("sim", fixture.identity_server());
    /// assert!(config.write_log);
    /// # Ok(())
    /// # }
    /// ```
    pub fn new_value(name: &str, tls: ServerTlsIdentity) -> ConfigGnmiSimulator {
        ConfigGnmiSimulator {
            name: name.to_string(),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            authorize_listen_outside_loopback: false,
            tls,
            authentication: GnmiAuthentication::NoneEntry,
            version_gnmi: "0.10.0".to_string(),
            encodings: vec![ControlEncoding::JsonIetf, ControlEncoding::Json],
            models: Vec::new(),
            origin_by_default: String::new(),
            schemas: BTreeMap::new(),
            data_initial: BTreeMap::new(),
            mode_datastore: ModeDatastore::Standard,
            quirks: GnmiQuirks::default(),
            defaults: SimulatedDefaults::default(),
            behaviors: GnmiBehaviors::default(),
            subscribe: SubscribeSettings::default(),
            limits: SimulatorGnmiLimits::default(),
            timestamp_fixed_ns: None,
            write_log: true,
        }
    }

    /// Checks the configuration without network: loopback listen address (unless option), certificate and
    /// key readable, at least one encoding, consistent schemas (list keys present), failure patterns
    /// parsable, limits and timeouts non-zero. Returns [`TestkitError::Configuration`] or [`TestkitError::Tls`].
    pub fn verify(&self) -> Result<(), TestkitError> {
        _verify_proto_types();
        if self.name.is_empty() {
            return Err(configuration_error("nom du simulateur vide"));
        }
        if !self.listen.ip().is_loopback() && !self.authorize_listen_outside_loopback {
            return Err(configuration_error("adresse d'écoute hors loopback"));
        }
        if self.encodings.is_empty() {
            return Err(configuration_error("aucun encodage gNMI annoncé"));
        }
        let mut encodings = self.encodings.clone();
        encodings.sort_by_key(|e| *e as u8);
        encodings.dedup();
        if encodings.len() != self.encodings.len() {
            return Err(configuration_error("encodage gNMI annoncé plusieurs fois"));
        }
        if self.limits.message_max == 0
            || self.limits.max_paths == 0
            || self.limits.json_max_depth == 0
            || self.limits.max_connections == 0
            || self.limits.flow_max == 0
            || self.limits.queue_flow_bytes_max == 0
            || self.limits.log_max_bytes == 0
            || self.limits.tls_handshake_timeout.is_zero()
            || self.limits.inactivity_timeout.is_zero()
        {
            return Err(configuration_error("limite ou délai nul"));
        }
        let key = self.tls.private_key_pem.value();
        if !self.tls.chain_pem.contains("BEGIN CERTIFICATE")
            || !self.tls.chain_pem.contains("END CERTIFICATE")
            || !key.contains("BEGIN")
            || !key.contains("PRIVATE")
            || !key.contains("KEY")
            || !key.contains("END")
        {
            return Err(TestkitError::Tls {
                reason: "certificat ou clé privée PEM illisible".into(),
            });
        }
        for schema in self.schemas.values() {
            for l in &schema.lists {
                if l.keys.is_empty() {
                    return Err(configuration_error("liste du schéma sans clé"));
                }
            }
        }
        for failure in &self.behaviors.outages {
            if let GnmiTrigger::Path { pattern, .. } = &failure.trigger {
                ControlPath::parse(pattern)
                    .map_err(|_| configuration_error("motif de panne gNMI invalide"))?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Request log
// ---------------------------------------------------------------------------

/// RPC gNMI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RpcGnmi {
    /// `Capabilities`.
    Capabilities,
    /// `Get`.
    Get,
    /// `Set`.
    Set,
    /// `Subscribe` (one stream message = one log entry).
    Subscribe,
}

/// What the simulator did with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulatedDecision {
    /// Handled normally; code `OK`.
    Processed,
    /// Ended with an error status (nothing applied, except `applied_one`).
    Status {
        /// gRPC code returned.
        code: i32,
        /// True if the transaction was **applied** before
        /// the error was returned (`StatusAfterApplication` or `CutAfterApply` failure).
        applied_one: bool,
    },
    /// Connection cut by a failure.
    Severed {
        /// True if the transaction was applied before the cut.
        applied_one: bool,
    },
    /// No response (`Silent` failure).
    Quiet,
}

/// A request received, as the simulator saw it.
///
/// **No secret**: metadata (password) is not kept, only the user name. The bytes are the
/// **configuration sent**: do not copy them into a report.
#[derive(Clone, PartialEq, Eq)]
pub struct CapturedGnmiRequest {
    /// Sequence number (from 1), for the whole simulator.
    pub number_value: u64,
    /// Connection number (from 1).
    pub connection: u64,
    /// RPC.
    pub rpc: RpcGnmi,
    /// Reception time, in nanoseconds since the Unix epoch.
    pub received_to_ns: i64,
    /// **Exact** protobuf message received (without the 5-byte gRPC header,
    /// without metadata), to compare with what the client says it sent. Exactness
    /// is ensured by a **raw codec** on the server side: the service receives the
    /// wire bytes without decoding or re-encoding them; the simulator then decodes
    /// them itself with [`decode_set_request`]. **gRPC compression is refused** (`grpc-encoding` other than `identity`:
    /// `UNIMPLEMENTED`), otherwise the kept bytes would not be the wire bytes.
    pub bytes: Vec<u8>,
    /// User name announced in the metadata, if any.
    pub user: Option<String>,
    /// True if call authentication succeeded (or is not required).
    pub authenticated: bool,
    /// Simulator decision.
    pub decision: SimulatedDecision,
}

impl fmt::Debug for CapturedGnmiRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequeteCaptureeGnmi")
            .field("numero", &self.number_value)
            .field("rpc", &self.rpc)
            .field("octets", &self.bytes.len())
            .field("decision", &self.decision)
            .finish()
    }
}

impl CapturedGnmiRequest {
    /// Decodes the bytes into `SetRequest` (returns `None` if `rpc` is not `Set`).
    /// Uses [`decode_set_request`], **the same decoder as the simulator** (what the
    /// simulator applied is what the kit re-reads), and **not** the
    /// one of `nos-connect`: this is what makes the proof independent.
    ///
    /// ```no_run
    /// # fn f(request: &nos_testkit::sim_gnmi::CapturedGnmiRequest) -> Result<(), nos_testkit::sim_gnmi::TestkitError> {
    /// if let Some(set) = request.request_set()? {
    ///     println!("{}", set.describe());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn request_set(&self) -> Result<Option<SetRequest>, TestkitError> {
        if self.rpc != RpcGnmi::Set {
            return Ok(None);
        }
        decode_set_request(&self.bytes).map(Some)
    }

    /// Decodes the bytes into `GetRequest` (returns `None` if `rpc` is not `Get`).
    pub fn request_get(&self) -> Result<Option<GetRequest>, TestkitError> {
        if self.rpc != RpcGnmi::Get {
            return Ok(None);
        }
        decode_get_request(&self.bytes).map(Some)
    }
}

fn decode_get_request(bytes: &[u8]) -> Result<GetRequest, TestkitError> {
    if bytes.len() > SimulatorGnmiLimits::default().message_max {
        return Err(protocol_error("GetRequest dépasse la taille maximale"));
    }
    let raw = proto::GetRequest::decode(bytes)
        .map_err(|_| protocol_error("GetRequest protobuf invalide"))?;
    if raw.path.len() > SimulatorGnmiLimits::default().max_paths {
        return Err(protocol_error(
            "GetRequest dépasse le nombre maximal de chemins",
        ));
    }
    Ok(GetRequest {
        path_prefix: raw.prefix.map(prefix_from_proto).transpose()?,
        paths: raw
            .path
            .into_iter()
            .map(path_from_proto)
            .collect::<Result<_, _>>()?,
        data_type: match raw.r#type {
            1 => ControlDataType::Config,
            2 => ControlDataType::State,
            3 => ControlDataType::Operational,
            _ => ControlDataType::All,
        },
        encoding: match raw.encoding {
            0 => ControlEncoding::Json,
            1 => ControlEncoding::Bytes,
            2 => ControlEncoding::Proto,
            3 => ControlEncoding::Ascii,
            _ => ControlEncoding::JsonIetf,
        },
    })
}

/// Decodes a `SetRequest` protobuf (default limits of
/// [`SimulatorGnmiLimits`]; never panics, returns [`TestkitError::Protocol`]).
pub fn decode_set_request(bytes: &[u8]) -> Result<SetRequest, TestkitError> {
    use prost::Message;
    if bytes.len() > SimulatorGnmiLimits::default().message_max {
        return Err(protocol_error(
            "SetRequest dépasse la taille maximale de 16 Mio",
        ));
    }
    let raw = proto::SetRequest::decode(bytes)
        .map_err(|_| protocol_error("SetRequest protobuf invalide"))?;
    if raw
        .delete
        .len()
        .saturating_add(raw.replace.len())
        .saturating_add(raw.update.len())
        > SimulatorGnmiLimits::default().max_paths
    {
        return Err(protocol_error(
            "SetRequest dépasse le nombre maximal de chemins",
        ));
    }
    let path_prefix = raw.prefix.map(prefix_from_proto).transpose()?;
    let mut request = SetRequest {
        path_prefix,
        ..SetRequest::default()
    };
    for p in raw.delete {
        request.deletions.push(path_from_proto(p)?);
    }
    for u in raw.replace {
        request.replacements.push(update_from_proto(u)?);
    }
    for u in raw.update {
        request.updates.push(update_from_proto(u)?);
    }
    Ok(request)
}

/// Encodes a [`SetRequest`] into `SetRequest` protobuf (inverse of [`decode_set_request`]; used for round-trip properties and to send
/// a crafted request).
pub fn encode_set_request(request: &SetRequest) -> Result<Vec<u8>, TestkitError> {
    use prost::Message;
    let mut raw = proto::SetRequest {
        prefix: request.path_prefix.as_ref().map(prefix_to_proto),
        ..Default::default()
    };
    for p in &request.deletions {
        raw.delete.push(path_to_proto(p));
    }
    for u in &request.replacements {
        raw.replace.push(update_to_proto(u)?);
    }
    for u in &request.updates {
        raw.update.push(update_to_proto(u)?);
    }
    Ok(raw.encode_to_vec())
}

fn elements_from_proto(
    elements: Vec<proto::PathElem>,
) -> Result<Vec<ControlItem>, TestkitError> {
    const ELEMENTS_MAX: usize = 1_024;
    const WILDCARDS_MAX: usize = 8;
    if elements.len() > ELEMENTS_MAX
        || elements.iter().filter(|e| e.name == "...").count() > WILDCARDS_MAX
    {
        return Err(protocol_error("chemin trop long ou trop de jokers"));
    }
    elements
        .into_iter()
        .map(|e| {
            if e.name.is_empty()
                || e.key.keys().any(String::is_empty)
                || e.key.values().any(String::is_empty)
            {
                return Err(protocol_error("nom d'élément ou clé de chemin vide"));
            }
            Ok(ControlItem {
                name: e.name,
                keys: e.key.into_iter().collect(),
            })
        })
        .collect()
}

fn path_from_proto(p: proto::Path) -> Result<ControlPath, TestkitError> {
    if !p.target.is_empty() {
        return Err(protocol_error(
            "target est interdit dans un chemin non préfixe",
        ));
    }
    Ok(ControlPath {
        origin: if p.origin.is_empty() {
            None
        } else {
            Some(p.origin)
        },
        elements: elements_from_proto(p.elem)?,
    })
}

fn path_to_proto(p: &ControlPath) -> proto::Path {
    proto::Path {
        origin: p.origin.clone().unwrap_or_default(),
        target: String::new(),
        elem: p
            .elements
            .iter()
            .map(|e| proto::PathElem {
                name: e.name.clone(),
                key: e.keys.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            })
            .collect(),
    }
}

fn prefix_from_proto(p: proto::Path) -> Result<ControlPrefix, TestkitError> {
    Ok(ControlPrefix {
        origin: if p.origin.is_empty() {
            None
        } else {
            Some(p.origin)
        },
        target: if p.target.is_empty() {
            None
        } else {
            Some(p.target)
        },
        elements: elements_from_proto(p.elem)?,
    })
}

fn prefix_to_proto(p: &ControlPrefix) -> proto::Path {
    proto::Path {
        origin: p.origin.clone().unwrap_or_default(),
        target: p.target.clone().unwrap_or_default(),
        elem: p
            .elements
            .iter()
            .map(|e| proto::PathElem {
                name: e.name.clone(),
                key: e.keys.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            })
            .collect(),
    }
}

fn update_from_proto(u: proto::Update) -> Result<UpdateControl, TestkitError> {
    let value = u
        .val
        .ok_or_else(|| protocol_error("TypedValue absent dans Update"))?;
    let value = match value
        .value
        .ok_or_else(|| protocol_error("TypedValue sans valeur"))?
    {
        proto::typed_value::Value::JsonIetfVal(v) => ControlValue::JsonIetf(v),
        proto::typed_value::Value::JsonVal(v) => ControlValue::Json(v),
        proto::typed_value::Value::StringVal(v) => ControlValue::Text(v),
        proto::typed_value::Value::IntVal(v) => ControlValue::Integer(v),
        proto::typed_value::Value::UintVal(v) => ControlValue::UnsignedInteger(v),
        proto::typed_value::Value::BoolVal(v) => ControlValue::Boolean(v),
        _ => return Err(protocol_error("forme TypedValue non prise en charge")),
    };
    Ok(UpdateControl {
        path: path_from_proto(
            u.path
                .ok_or_else(|| protocol_error("chemin Update absent"))?,
        )?,
        value,
    })
}

fn update_to_proto(u: &UpdateControl) -> Result<proto::Update, TestkitError> {
    use proto::typed_value::Value as V;
    let value = match &u.value {
        ControlValue::JsonIetf(v) => V::JsonIetfVal(v.clone()),
        ControlValue::Json(v) => V::JsonVal(v.clone()),
        ControlValue::Text(v) => V::StringVal(v.clone()),
        ControlValue::Integer(v) => V::IntVal(*v),
        ControlValue::UnsignedInteger(v) => V::UintVal(*v),
        ControlValue::Boolean(v) => V::BoolVal(*v),
    };
    Ok(proto::Update {
        path: Some(path_to_proto(&u.path)),
        val: Some(proto::TypedValue { value: Some(value) }),
        duplicates: 0,
    })
}

// ---------------------------------------------------------------------------
// Simulator
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct GnmiState {
    config: Arc<ConfigGnmiSimulator>,
    data: Arc<RwLock<BTreeMap<String, Value>>>,
    lock_set: Arc<Mutex<()>>,
    log: Arc<std::sync::Mutex<Vec<CapturedGnmiRequest>>>,
    counters: Arc<std::sync::Mutex<BTreeMap<RpcGnmi, u64>>>,
    events: broadcast::Sender<()>,
    number_value: Arc<std::sync::Mutex<u64>>,
    outages: Arc<std::sync::Mutex<ActiveFailures>>,
    connections: Arc<AtomicUsize>,
    flow: Arc<AtomicUsize>,
    stopping: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Default)]
struct ActiveFailures {
    rules: Vec<GnmiFailure>,
    exhausted_all: Vec<bool>,
    requests: u64,
    connections: u64,
}

impl GnmiState {
    async fn timeout(&self, size: usize) {
        let mut random = Random::new(self.config.behaviors.seed);
        let timeout = self
            .config
            .behaviors
            .latency
            .compute(size, &mut random);
        if !timeout.is_zero() {
            tokio::time::sleep(timeout).await;
        }
    }
    fn capture(
        &self,
        rpc: RpcGnmi,
        bytes: Vec<u8>,
        metadata: &tonic::metadata::MetadataMap,
        authenticated: bool,
    ) -> u64 {
        let mut counters = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let count = counters.entry(rpc).or_default();
        *count = count.saturating_add(1);
        drop(counters);
        let bytes = metadata
            .get("x-nos-testkit-raw")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| hex_decode(s, self.config.limits.log_max_bytes))
            .unwrap_or(bytes);
        if !self.config.write_log || bytes.len() > self.config.limits.log_max_bytes {
            return 0;
        }
        let user = metadata
            .get("username")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        let mut seq = self.number_value.lock().unwrap_or_else(|e| e.into_inner());
        *seq = seq.saturating_add(1);
        let item = CapturedGnmiRequest {
            number_value: *seq,
            connection: 1,
            rpc,
            received_to_ns: now_ns(),
            bytes,
            user,
            authenticated,
            decision: SimulatedDecision::Processed,
        };
        let mut bytes: usize = log.iter().map(|old| old.bytes.len()).sum();
        while bytes.saturating_add(item.bytes.len()) > self.config.limits.log_max_bytes
            && !log.is_empty()
        {
            if let Some(old) = log.first() {
                bytes = bytes.saturating_sub(old.bytes.len());
            }
            log.remove(0);
        }
        log.push(item);
        *seq
    }

    fn failure(&self, rpc: RpcGnmi, path: Option<&ControlPath>) -> Option<GnmiEffect> {
        let mut active_set = self.outages.lock().unwrap_or_else(|e| e.into_inner());
        active_set.requests = active_set.requests.saturating_add(1);
        for i in 0..active_set.rules.len() {
            if active_set.exhausted_all.get(i).copied().unwrap_or(false) {
                continue;
            }
            let failure = active_set.rules[i].clone();
            let triggers = match &failure.trigger {
                GnmiTrigger::Always => true,
                GnmiTrigger::AfterRequests(n) => active_set.requests == n.saturating_add(1),
                GnmiTrigger::Rpc(r) => *r == rpc,
                GnmiTrigger::Path { rpc: target, pattern } => {
                    target.is_none_or(|r| r == rpc)
                        && path.is_some_and(|p| pattern_matches(pattern, p))
                }
                GnmiTrigger::AfterConnections(_) => false,
            };
            if triggers {
                if failure.repetition == Repetition::Once
                    && let Some(exhausted) = active_set.exhausted_all.get_mut(i)
                {
                    *exhausted = true;
                }
                return Some(failure.effect);
            }
        }
        None
    }

    fn failure_path(&self, rpc: RpcGnmi, path: &ControlPath) -> Option<GnmiEffect> {
        let mut active_set = self.outages.lock().unwrap_or_else(|e| e.into_inner());
        for i in 0..active_set.rules.len() {
            if active_set.exhausted_all.get(i).copied().unwrap_or(false) {
                continue;
            }
            let failure = active_set.rules[i].clone();
            let GnmiTrigger::Path { rpc: target, pattern } = failure.trigger else {
                continue;
            };
            if target.is_some_and(|r| r != rpc) || !pattern_matches(&pattern, path) {
                continue;
            }
            if failure.repetition == Repetition::Once
                && let Some(e) = active_set.exhausted_all.get_mut(i)
            {
                *e = true;
            }
            return Some(failure.effect);
        }
        None
    }

    fn refuse_connection(&self) -> bool {
        let mut active_set = self.outages.lock().unwrap_or_else(|e| e.into_inner());
        active_set.connections = active_set.connections.saturating_add(1);
        for i in 0..active_set.rules.len() {
            if active_set.exhausted_all.get(i).copied().unwrap_or(false) {
                continue;
            }
            let p = active_set.rules[i].clone();
            let triggers = match p.trigger {
                GnmiTrigger::Always => p.effect == GnmiEffect::RefuseConnection,
                GnmiTrigger::AfterConnections(n) => active_set.connections >= n.max(1),
                _ => false,
            };
            if triggers && p.effect == GnmiEffect::RefuseConnection {
                if p.repetition == Repetition::Once
                    && let Some(e) = active_set.exhausted_all.get_mut(i)
                {
                    *e = true;
                }
                return true;
            }
        }
        false
    }

    fn decision(&self, number_value: u64, decision: SimulatedDecision) {
        if let Ok(mut log) = self.log.lock()
            && let Some(entry) = log.iter_mut().find(|r| r.number_value == number_value)
        {
            entry.decision = decision;
        }
    }
}

fn hex_decode(text: &str, limit: usize) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() / 2 > limit {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        out.push((digit(pair[0])? << 4) | digit(pair[1])?);
    }
    Some(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[derive(Clone, PartialEq, prost::Message)]
struct DetailsSetProto {
    #[prost(message, repeated, tag = "1")]
    operations: Vec<DetailOperationProto>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct DetailOperationProto {
    #[prost(int32, tag = "1")]
    operation: i32,
    #[prost(message, optional, tag = "2")]
    path: Option<proto::Path>,
    #[prost(int32, tag = "3")]
    code: i32,
    #[prost(string, tag = "4")]
    message: String,
}

fn pattern_matches(pattern: &str, path: &ControlPath) -> bool {
    let Ok(m) = ControlPath::parse(pattern) else {
        return false;
    };
    if m.elements.len() != path.elements.len() {
        return false;
    }
    m.elements.iter().zip(&path.elements).all(|(a, b)| {
        (a.name == "*" || a.name == b.name)
            && a.keys
                .iter()
                .all(|(k, v)| v == "*" || b.keys.get(k) == Some(v))
    })
}

struct ActiveConnection(Arc<AtomicUsize>);
impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct TcpFlow {
    socket: tokio::net::TcpStream,
    _guard: ActiveConnection,
    last_exchange: Instant,
    tls_handshake_timeout: Duration,
    inactivity: Duration,
    exchange_started: bool,
    timer: Pin<Box<tokio::time::Sleep>>,
}

fn activate_nodelay(socket: &tokio::net::TcpStream) -> std::io::Result<()> {
    socket.set_nodelay(true)
}

impl TcpFlow {
    fn new(
        socket: tokio::net::TcpStream,
        counter: Arc<AtomicUsize>,
        tls_handshake_timeout: Duration,
        inactivity: Duration,
    ) -> TcpFlow {
        TcpFlow {
            socket,
            _guard: ActiveConnection(counter),
            last_exchange: Instant::now(),
            tls_handshake_timeout,
            inactivity,
            exchange_started: false,
            timer: Box::pin(tokio::time::sleep(tls_handshake_timeout)),
        }
    }
    fn reset(&mut self) {
        self.last_exchange = Instant::now();
        if !self.exchange_started {
            self.exchange_started = true;
        }
        self.timer
            .as_mut()
            .reset(tokio::time::Instant::now() + self.inactivity);
    }
}

impl AsyncRead for TcpFlow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let limit = if self.exchange_started {
            self.inactivity
        } else {
            self.tls_handshake_timeout
        };
        if self.last_exchange.elapsed() >= limit {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.socket).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                self.reset();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(v) => Poll::Ready(v),
            Poll::Pending => match self.timer.as_mut().poll(cx) {
                Poll::Ready(_) => Poll::Ready(Ok(())),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl AsyncWrite for TcpFlow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.socket).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) if n > 0 => {
                self.reset();
                Poll::Ready(Ok(n))
            }
            v => v,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}

impl tonic::transport::server::Connected for TcpFlow {
    type ConnectInfo = tonic::transport::server::TcpConnectInfo;
    fn connect_info(&self) -> Self::ConnectInfo {
        tonic::transport::server::TcpConnectInfo {
            local_addr: self.socket.local_addr().ok(),
            remote_addr: self.socket.peer_addr().ok(),
        }
    }
}

#[expect(clippy::result_large_err)] // tonic::Status is imposed by the gRPC signature.
fn auth(request: &Request<impl Sized>, config: &ConfigGnmiSimulator) -> Result<(), Status> {
    if let GnmiAuthentication::Credentials(accepted_items) = &config.authentication {
        let u = request
            .metadata()
            .get("username")
            .and_then(|v| v.to_str().ok());
        let p = request
            .metadata()
            .get("password")
            .and_then(|v| v.to_str().ok());
        let ok = accepted_items.iter().any(|a| {
            let at = a.user.as_bytes();
            let ap = a.password.value().as_bytes();
            u.is_some_and(|x| constant_equal(x.as_bytes(), at))
                && p.is_some_and(|x| constant_equal(x.as_bytes(), ap))
        });
        if !ok {
            return Err(Status::unauthenticated("identifiants invalides"));
        }
    }
    Ok(())
}

fn constant_equal(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

#[expect(clippy::result_large_err)]
fn expand_json(
    root: &Value,
    path: &[ControlItem],
) -> Result<Vec<(Vec<ControlItem>, Value)>, Status> {
    const VISITS_MAX: usize = 100_000;
    let mut out = Vec::new();
    let mut pending = vec![(root, 0usize, Vec::<ControlItem>::new())];
    let mut visits = 0usize;
    while let Some((node, index, actual)) = pending.pop() {
        visits = visits.saturating_add(1);
        if visits > VISITS_MAX {
            return Err(Status::invalid_argument(
                "expansion du chemin trop volumineuse",
            ));
        }
        if index == path.len() {
            out.push((actual, node.clone()));
            continue;
        }
        let element = &path[index];
        if element.name == "..." {
            pending.push((node, index + 1, actual.clone()));
            match node {
                Value::Object(map) => {
                    if pending.len().saturating_add(map.len()) > VISITS_MAX {
                        return Err(Status::invalid_argument(
                            "expansion du chemin trop volumineuse",
                        ));
                    }
                    for (name, value) in map.iter().rev() {
                        let mut next = actual.clone();
                        next.push(ControlItem {
                            name: name.clone(),
                            keys: BTreeMap::new(),
                        });
                        pending.push((value, index, next));
                    }
                }
                Value::Array(values) => {
                    if pending.len().saturating_add(values.len()) > VISITS_MAX {
                        return Err(Status::invalid_argument(
                            "expansion du chemin trop volumineuse",
                        ));
                    }
                    for value in values.iter().rev() {
                        if let Some(object) = value.as_object() {
                            let keys = object
                                .iter()
                                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                                .collect();
                            let mut next = actual.clone();
                            if let Some(last) = next.last_mut() {
                                last.keys = keys;
                            }
                            pending.push((value, index, next));
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let Value::Object(map) = node else { continue };
        let candidates: Vec<_> = if element.name == "*" {
            map.iter().collect()
        } else {
            map.get_key_value(&element.name).into_iter().collect()
        };
        if pending.len().saturating_add(candidates.len()) > VISITS_MAX {
            return Err(Status::invalid_argument(
                "expansion du chemin trop volumineuse",
            ));
        }
        for (name, value) in candidates.into_iter().rev() {
            if let Value::Array(values) = value
                && !element.keys.is_empty()
            {
                for child in values.iter().rev().filter(|v| {
                    element.keys.iter().all(|(k, x)| {
                        v.get(k)
                            .and_then(key_text)
                            .is_some_and(|s| x == "*" || s == *x)
                    })
                }) {
                    let keys = element
                        .keys
                        .keys()
                        .filter_map(|k| child.get(k).and_then(key_text).map(|s| (k.clone(), s)))
                        .collect();
                    let mut next = actual.clone();
                    next.push(ControlItem {
                        name: name.clone(),
                        keys: keys,
                    });
                    pending.push((child, index + 1, next));
                }
                continue;
            }
            let mut next = actual.clone();
            next.push(ControlItem {
                name: name.clone(),
                keys: BTreeMap::new(),
            });
            pending.push((value, index + 1, next));
        }
    }
    Ok(out)
}

fn schema_path_matches(pattern: &str, path: &[ControlItem]) -> bool {
    let Ok(schema) = ControlPath::parse(pattern) else {
        return false;
    };
    schema.elements.len() == path.len()
        && schema
            .elements
            .iter()
            .zip(path)
            .all(|(a, b)| a.name == b.name)
}

fn filter_json_type(
    value: &Value,
    path: &mut Vec<ControlItem>,
    schema: Option<&LightGnmiSchema>,
    ty: ControlDataType,
    state_reflects: bool,
) -> Option<Value> {
    let Some(schema) = schema else {
        return Some(value.clone());
    };
    if let Some(leaf) = schema
        .leaves
        .iter()
        .find(|leaf| schema_path_matches(&leaf.path, path))
    {
        let keep = match ty {
            ControlDataType::All => true,
            ControlDataType::Config => leaf.config,
            ControlDataType::State => !leaf.config || state_reflects,
            ControlDataType::Operational => !leaf.config,
        };
        return keep.then(|| value.clone());
    }
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, child) in map {
                path.push(ControlItem {
                    name: key.clone(),
                    keys: BTreeMap::new(),
                });
                if let Some(v) = filter_json_type(child, path, Some(schema), ty, state_reflects) {
                    out.insert(key.clone(), v);
                }
                path.pop();
            }
            (!out.is_empty()).then_some(Value::Object(out))
        }
        Value::Array(array) => {
            let mut out = Vec::new();
            for child in array {
                let keys = child
                    .as_object()
                    .map(|obj| {
                        obj.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(last) = path.last_mut() {
                    last.keys = keys;
                }
                if let Some(v) = filter_json_type(child, path, Some(schema), ty, state_reflects) {
                    out.push(v);
                }
            }
            (!out.is_empty()).then_some(Value::Array(out))
        }
        _ => None,
    }
}

fn json_update(
    root: &mut Value,
    path: &[ControlItem],
    value: Option<Value>,
    replace: bool,
) -> bool {
    json_update_indexed(root, path, value, replace, &mut HashMap::new())
}

type KeyListSignature = Vec<(String, String)>;
type IndexListsJson = HashMap<String, HashMap<KeyListSignature, usize>>;

fn signature_key_list(
    value: &Value,
    keys: &BTreeMap<String, String>,
) -> Option<KeyListSignature> {
    keys.keys()
        .map(|key| {
            value
                .get(key)
                .and_then(key_text)
                .map(|value| (key.clone(), value))
        })
        .collect()
}

fn signature_request_list(keys: &BTreeMap<String, String>) -> KeyListSignature {
    keys.iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

fn index_path_list(path_prefix: &[ControlItem], element: &ControlItem) -> String {
    let mut path = path_prefix.to_vec();
    let mut list = element.clone();
    for value in list.keys.values_mut() {
        value.clear();
    }
    path.push(list);
    ControlPath {
        origin: None,
        elements: path,
    }
    .to_string()
}

fn json_update_indexed(
    root: &mut Value,
    path: &[ControlItem],
    value: Option<Value>,
    replace: bool,
    index_lists: &mut IndexListsJson,
) -> bool {
    json_update_indexed_internal(root, path, value, replace, index_lists, &mut Vec::new())
}

fn json_update_indexed_internal(
    root: &mut Value,
    path: &[ControlItem],
    value: Option<Value>,
    replace: bool,
    index_lists: &mut IndexListsJson,
    path_prefix: &mut Vec<ControlItem>,
) -> bool {
    if path.is_empty() {
        if let Some(v) = value {
            *root = v;
        } else {
            *root = Value::Null;
        }
        return true;
    }
    let default_element = ControlItem::default();
    let (first, tail) = path.split_first().unwrap_or((&default_element, &[]));
    match root {
        Value::Object(map) => {
            if tail.is_empty() && value.is_none() && first.keys.is_empty() {
                map.remove(&first.name);
                return true;
            }
            if first.keys.is_empty() {
                if tail.is_empty() {
                    if let Some(v) = value {
                        if replace {
                            map.insert(first.name.clone(), v);
                        } else if let Some(existing) = map.get_mut(&first.name) {
                            merge_json(existing, v);
                        } else {
                            map.insert(first.name.clone(), v);
                        }
                    }
                } else {
                    if value.is_none() && !map.contains_key(&first.name) {
                        return true;
                    }
                    let child = map
                        .entry(first.name.clone())
                        .or_insert(Value::Object(Default::default()));
                    path_prefix.push(first.clone());
                    let outcome = json_update_indexed_internal(
                        child,
                        tail,
                        value,
                        replace,
                        index_lists,
                        path_prefix,
                    );
                    path_prefix.pop();
                    return outcome;
                }
                true
            } else if let Some(Value::Array(a)) = map.get_mut(&first.name) {
                if tail.is_empty() && value.is_none() {
                    let idx = a.iter().position(|v| {
                        first
                            .keys
                            .iter()
                            .all(|(k, x)| v.get(k).and_then(key_text).is_some_and(|s| s == *x))
                    });
                    if let Some(i) = idx {
                        a.remove(i);
                    }
                    return true;
                }
                let index_path =
                    (!first.keys.is_empty()).then(|| index_path_list(path_prefix, first));
                let key_request =
                    (!first.keys.is_empty()).then(|| signature_request_list(&first.keys));
                let idx = match (index_path.as_ref(), key_request.as_ref()) {
                    (Some(index_path), Some(key_request)) => {
                        let index = index_lists.entry(index_path.clone()).or_insert_with(|| {
                            let mut index = HashMap::new();
                            for (position, item) in a.iter().enumerate() {
                                if let Some(signature) = signature_key_list(item, &first.keys) {
                                    index.entry(signature).or_insert(position);
                                }
                            }
                            index
                        });
                        index
                            .get(key_request)
                            .copied()
                            .filter(|position| {
                                a.get(*position)
                                    .and_then(|item| signature_key_list(item, &first.keys))
                                    .as_ref()
                                    == Some(key_request)
                            })
                            .or_else(|| {
                                a.iter().position(|v| {
                                    first.keys.iter().all(|(k, x)| {
                                        v.get(k).and_then(key_text).is_some_and(|s| s == *x)
                                    })
                                })
                            })
                    }
                    _ => a.iter().position(|v| {
                        first
                            .keys
                            .iter()
                            .all(|(k, x)| v.get(k).and_then(key_text).is_some_and(|s| s == *x))
                    }),
                };
                let i = idx.unwrap_or_else(|| {
                    let mut o = serde_json::Map::new();
                    for (k, v) in &first.keys {
                        o.insert(k.clone(), Value::String(v.clone()));
                    }
                    a.push(Value::Object(o));
                    let position = a.len() - 1;
                    if let Some(index_path) = index_path.as_ref()
                        && let Some(signature) = signature_key_list(&a[position], &first.keys)
                    {
                        index_lists
                            .entry(index_path.clone())
                            .or_default()
                            .entry(signature)
                            .or_insert(position);
                    }
                    position
                });
                if tail.is_empty() {
                    if let Some(v) = value {
                        if replace {
                            a[i] = v;
                        } else {
                            merge_json(&mut a[i], v);
                        }
                    }
                    if let (Some(index_path), Some(key_request)) = (index_path, key_request)
                        && let Some(index) = index_lists.get_mut(&index_path)
                    {
                        index.remove(&key_request);
                        if let Some(signature) = signature_key_list(&a[i], &first.keys) {
                            index.insert(signature, i);
                        }
                    }
                    true
                } else {
                    path_prefix.push(first.clone());
                    let outcome = json_update_indexed_internal(
                        &mut a[i],
                        tail,
                        value,
                        replace,
                        index_lists,
                        path_prefix,
                    );
                    path_prefix.pop();
                    if let (Some(index_path), Some(key_request)) = (index_path, key_request)
                        && let Some(index) = index_lists.get_mut(&index_path)
                    {
                        index.remove(&key_request);
                        if let Some(signature) = signature_key_list(&a[i], &first.keys) {
                            index.insert(signature, i);
                        }
                    }
                    outcome
                }
            } else if !map.contains_key(&first.name) {
                // List still absent: a write creates it with its first item.
                if value.is_none() {
                    return true;
                }
                let mut o = serde_json::Map::new();
                for (k, v) in &first.keys {
                    o.insert(k.clone(), Value::String(v.clone()));
                }
                let mut element = Value::Object(o);
                let ok = if tail.is_empty() {
                    if let Some(v) = value {
                        if replace {
                            element = v;
                        } else {
                            merge_json(&mut element, v);
                        }
                    }
                    true
                } else {
                    path_prefix.push(first.clone());
                    let outcome = json_update_indexed_internal(
                        &mut element,
                        tail,
                        value,
                        replace,
                        index_lists,
                        path_prefix,
                    );
                    path_prefix.pop();
                    outcome
                };
                if ok {
                    map.insert(first.name.clone(), Value::Array(vec![element]));
                }
                ok
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Text of a list key value: a gNMI path key is text; the corresponding JSON value may be a string,
/// a number or a boolean (`vlan-id`, `prefix-length`…).
fn key_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn merge_json(target: &mut Value, input: Value) {
    match (target, input) {
        (Value::Object(target), Value::Object(input)) => {
            for (k, v) in input {
                if let Some(existing) = target.get_mut(&k) {
                    merge_json(existing, v);
                } else {
                    target.insert(k, v);
                }
            }
        }
        (target, input) => *target = input,
    }
}

fn path_elements(path: &[ControlItem]) -> Vec<String> {
    path.iter().map(|e| e.name.clone()).collect()
}

fn schema_leaf<'a>(
    schema: &'a LightGnmiSchema,
    path: &[ControlItem],
) -> Option<&'a SimulatedLeaf> {
    schema
        .leaves
        .iter()
        .find(|f| schema_path_matches(&f.path, path))
}

fn validate_depth(value: &Value, max: usize, depth: usize) -> bool {
    if depth > max {
        return false;
    }
    match value {
        Value::Array(a) => a.iter().all(|v| validate_depth(v, max, depth + 1)),
        Value::Object(o) => o.values().all(|v| validate_depth(v, max, depth + 1)),
        _ => true,
    }
}

#[expect(clippy::result_large_err)] // gRPC errors keep their status and message.
fn validate_value(
    schema: &LightGnmiSchema,
    path: &[ControlItem],
    value: &Value,
) -> Result<(), Status> {
    if let Some(leaf) = schema_leaf(schema, path) {
        if !leaf.config {
            return Err(Status::invalid_argument(format!(
                "{} est une feuille d'état",
                ControlPath {
                    origin: None,
                    elements: path.to_vec()
                }
            )));
        }
        let ok = match &leaf.leaf_type {
            LeafType::Free => {
                value.is_string() || value.is_number() || value.is_boolean() || value.is_null()
            }
            LeafType::Chain { max_length } => value
                .as_str()
                .is_some_and(|s| max_length.is_none_or(|m| s.chars().count() <= m)),
            LeafType::Integer { min, max } => {
                value.as_i64().is_some_and(|n| n >= *min && n <= *max)
            }
            LeafType::Entier64 { min, max } => value
                .as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .is_some_and(|n| n >= *min && n <= *max),
            LeafType::Boolean => value.is_boolean(),
            LeafType::Enumeration(values) => value
                .as_str()
                .is_some_and(|s| values.iter().any(|v| v == s)),
        };
        return if ok {
            Ok(())
        } else {
            Err(Status::invalid_argument(format!(
                "valeur invalide pour {}",
                ControlPath {
                    origin: None,
                    elements: path.to_vec()
                }
            )))
        };
    }
    let prefix = path_elements(path);
    let has_descendant = schema.leaves.iter().any(|f| {
        ControlPath::parse(&f.path).ok().is_some_and(|p| {
            p.elements.len() > prefix.len()
                && p.elements.iter().zip(&prefix).all(|(a, b)| a.name == *b)
        })
    });
    if !has_descendant {
        return Err(Status::not_found(format!(
            "chemin hors schéma : {}",
            ControlPath {
                origin: None,
                elements: path.to_vec()
            }
        )));
    }
    match value {
        Value::Object(obj) => {
            for (key, child) in obj {
                let mut descendant = path.to_vec();
                descendant.push(ControlItem {
                    name: key.clone(),
                    keys: BTreeMap::new(),
                });
                validate_value(schema, &descendant, child)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                let keys = item
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                            .collect::<BTreeMap<_, _>>()
                    })
                    .unwrap_or_default();
                let mut descendant = path.to_vec();
                if let Some(element) = descendant.last_mut() {
                    element.keys = keys;
                }
                validate_value(schema, &descendant, item)?;
            }
            Ok(())
        }
        _ => Err(Status::invalid_argument(format!(
            "conteneur invalide pour {}",
            ControlPath {
                origin: None,
                elements: path.to_vec()
            }
        ))),
    }
}

#[expect(clippy::result_large_err)] // gRPC errors keep their status and message.
fn validate_key_lists(schema: &LightGnmiSchema, path: &[ControlItem]) -> Result<(), Status> {
    for list in &schema.lists {
        let Ok(pattern) = ControlPath::parse(&list.path) else {
            continue;
        };
        let n = pattern.elements.len();
        if path.len() > n
            && path
                .iter()
                .zip(&pattern.elements)
                .all(|(a, b)| a.name == b.name)
            && path[n - 1].keys.len() != list.keys.len()
        {
            return Err(Status::invalid_argument(format!(
                "clés de liste incomplètes pour {}",
                ControlPath {
                    origin: None,
                    elements: path.to_vec()
                }
            )));
        }
    }
    if path.iter().any(|e| e.name == "*" || e.name == "...")
        || path.iter().any(|e| e.keys.values().any(|v| v == "*"))
    {
        return Err(Status::invalid_argument("joker interdit dans une écriture"));
    }
    Ok(())
}

fn flatten_notification(
    value: &Value,
    path: &mut Vec<ControlItem>,
    out: &mut Vec<proto::Update>,
) {
    match value {
        Value::Object(map) => {
            for (name, child) in map {
                path.push(ControlItem {
                    name: name.clone(),
                    keys: BTreeMap::new(),
                });
                flatten_notification(child, path, out);
                path.pop();
            }
        }
        Value::Array(items) => {
            for item in items {
                let keys = item
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(last) = path.last_mut() {
                    last.keys = keys;
                }
                flatten_notification(item, path, out);
                if let Some(last) = path.last_mut() {
                    last.keys.clear();
                }
            }
        }
        _ => {
            if let Ok(bytes) = serde_json::to_vec(value) {
                out.push(proto::Update {
                    path: Some(path_to_proto(&ControlPath {
                        origin: None,
                        elements: path.clone(),
                    })),
                    val: Some(proto::TypedValue {
                        value: Some(proto::typed_value::Value::JsonIetfVal(bytes)),
                    }),
                    duplicates: 0,
                });
            }
        }
    }
}

#[expect(clippy::result_large_err)]
async fn subscription_values(
    state: &GnmiState,
    list: &proto::SubscriptionList,
) -> Result<Vec<proto::Notification>, Status> {
    let data = state.data.read().await;
    let prefix = list.prefix.clone().unwrap_or_default();
    let path_prefix = prefix_from_proto(prefix.clone()).ok();
    let mut notifications = Vec::with_capacity(list.subscription.len());
    for sub in &list.subscription {
        let path = sub
            .path
            .clone()
            .and_then(|p| path_from_proto(p).ok())
            .unwrap_or_default();
        let full = path_prefix
            .as_ref()
            .map(|p| p.concatenate(&path))
            .unwrap_or_else(|| path.clone());
        let origin = full
            .origin
            .clone()
            .unwrap_or_else(|| state.config.origin_by_default.clone());
        let mut updates = Vec::new();
        if let Some(root) = data.get(&origin) {
            for (actual, value) in expand_json(root, &full.elements)? {
                let mut actual = actual;
                let n = path_prefix.as_ref().map_or(0, |p| p.elements.len());
                if n <= actual.len() {
                    actual.drain(..n);
                }
                flatten_notification(&value, &mut actual, &mut updates);
            }
        }
        notifications.push(proto::Notification {
            timestamp: state.config.timestamp_fixed_ns.unwrap_or_else(now_ns),
            prefix: Some(prefix.clone()),
            update: updates,
            delete: vec![],
            atomic: false,
        });
    }
    Ok(notifications)
}

fn filter_changes(
    previous: &proto::Notification,
    current: &proto::Notification,
) -> proto::Notification {
    let key = |u: &proto::Update| {
        u.path
            .as_ref()
            .map(|p| p.encode_to_vec())
            .unwrap_or_default()
    };
    let prior: BTreeMap<Vec<u8>, proto::Update> = previous
        .update
        .iter()
        .cloned()
        .map(|u| (key(&u), u))
        .collect();
    let after: BTreeMap<Vec<u8>, proto::Update> = current
        .update
        .iter()
        .cloned()
        .map(|u| (key(&u), u))
        .collect();
    let updates = after
        .iter()
        .filter_map(|(k, u)| (prior.get(k) != Some(u)).then_some(u.clone()))
        .collect();
    let mut deletes: Vec<proto::Path> = prior
        .keys()
        .filter(|k| !after.contains_key(*k))
        .filter_map(|k| prior.get(k).and_then(|u| u.path.clone()))
        .collect();
    if deletes.len() > 1 {
        let paths: Vec<ControlPath> = deletes
            .iter()
            .filter_map(|p| path_from_proto(p.clone()).ok())
            .collect();
        if paths.len() == deletes.len() {
            let keyed = paths
                .iter()
                .filter_map(|c| {
                    c.elements
                        .iter()
                        .position(|e| !e.keys.is_empty())
                        .map(|i| i + 1)
                })
                .min();
            if let Some(n) = keyed {
                let prefix = &paths[0].elements[..n];
                if paths
                    .iter()
                    .all(|c| c.elements.len() >= n && c.elements[..n] == *prefix)
                {
                    deletes = vec![path_to_proto(&ControlPath {
                        origin: None,
                        elements: prefix.to_vec(),
                    })];
                }
            }
        }
    }
    proto::Notification {
        timestamp: current.timestamp,
        prefix: current.prefix.clone(),
        update: updates,
        delete: deletes,
        atomic: false,
    }
}

#[tonic::async_trait]
impl proto::g_nmi_server::GNmi for GnmiState {
    async fn capabilities(
        &self,
        request: Request<proto::CapabilityRequest>,
    ) -> Result<Response<proto::CapabilityResponse>, Status> {
        if self.stopping.load(Ordering::Relaxed) {
            return Err(Status::unavailable("simulateur arrêté"));
        }
        let authenticated = auth(&request, &self.config);
        let number_value = self.capture(
            RpcGnmi::Capabilities,
            request.get_ref().encode_to_vec(),
            request.metadata(),
            authenticated.is_ok(),
        );
        if let Err(status) = authenticated {
            self.decision(
                number_value,
                SimulatedDecision::Status {
                    code: status.code() as i32,
                    applied_one: false,
                },
            );
            return Err(status);
        }
        if let Some(effect) = self.failure(RpcGnmi::Capabilities, None) {
            match effect {
                GnmiEffect::Status { code, message } => {
                    self.decision(
                        number_value,
                        SimulatedDecision::Status {
                            code,
                            applied_one: false,
                        },
                    );
                    return Err(Status::new(tonic::Code::from_i32(code), message));
                }
                GnmiEffect::Silent => {
                    self.decision(number_value, SimulatedDecision::Quiet);
                    std::future::pending::<()>().await;
                }
                GnmiEffect::Timeout(d) => tokio::time::sleep(d).await,
                GnmiEffect::CutConnection | GnmiEffect::RefuseConnection => {
                    self.decision(number_value, SimulatedDecision::Severed { applied_one: false });
                    return Err(Status::unavailable("connexion coupée"));
                }
                _ => {}
            }
        }
        self.timeout(0).await;
        Ok(Response::new(proto::CapabilityResponse {
            supported_models: self
                .config
                .models
                .iter()
                .map(|m| proto::ModelData {
                    name: m.name.clone(),
                    organization: m.organization.clone(),
                    version: m.version.clone(),
                })
                .collect(),
            supported_encodings: self
                .config
                .encodings
                .iter()
                .map(|e| match e {
                    ControlEncoding::Json => 0,
                    ControlEncoding::Bytes => 1,
                    ControlEncoding::Proto => 2,
                    ControlEncoding::Ascii => 3,
                    ControlEncoding::JsonIetf => 4,
                })
                .collect(),
            g_nmi_version: self.config.version_gnmi.clone(),
        }))
    }
    async fn get(
        &self,
        request: Request<proto::GetRequest>,
    ) -> Result<Response<proto::GetResponse>, Status> {
        if self.stopping.load(Ordering::Relaxed) {
            return Err(Status::unavailable("simulateur arrêté"));
        }
        let authenticated = auth(&request, &self.config);
        let number_value = self.capture(
            RpcGnmi::Get,
            request.get_ref().encode_to_vec(),
            request.metadata(),
            authenticated.is_ok(),
        );
        if let Err(status) = authenticated {
            self.decision(
                number_value,
                SimulatedDecision::Status {
                    code: status.code() as i32,
                    applied_one: false,
                },
            );
            return Err(status);
        }
        if request.get_ref().encoded_len() > self.config.limits.message_max {
            return Err(Status::resource_exhausted("message Get trop grand"));
        }
        if let Some(effect) = self.failure(RpcGnmi::Get, None) {
            match effect {
                GnmiEffect::Status { code, message } => {
                    self.decision(
                        number_value,
                        SimulatedDecision::Status {
                            code,
                            applied_one: false,
                        },
                    );
                    return Err(Status::new(tonic::Code::from_i32(code), message));
                }
                GnmiEffect::Silent => {
                    self.decision(number_value, SimulatedDecision::Quiet);
                    std::future::pending::<()>().await;
                }
                GnmiEffect::Timeout(d) => tokio::time::sleep(d).await,
                GnmiEffect::CutConnection | GnmiEffect::RefuseConnection => {
                    self.decision(number_value, SimulatedDecision::Severed { applied_one: false });
                    return Err(Status::unavailable("connexion coupée"));
                }
                _ => {}
            }
        }
        self.timeout(0).await;
        let r = request.into_inner();
        if r.path.len() > self.config.limits.max_paths {
            return Err(Status::invalid_argument("trop de chemins dans Get"));
        }
        let enc_short = proto::Encoding::try_from(r.encoding)
            .map_err(|_| Status::unimplemented("encodage non pris en charge"))?;
        if !self
            .config
            .encodings
            .iter()
            .any(|e| *e as i32 == enc_short as i32)
        {
            return Err(Status::unimplemented("encodage non pris en charge"));
        }
        let prefix_proto = r.prefix.clone();
        let prefix = r
            .prefix
            .map(prefix_from_proto)
            .transpose()
            .map_err(|_| Status::invalid_argument("préfixe invalide"))?;
        let data = self.data.read().await;
        let mut notifications = Vec::new();
        for p in r.path {
            let path =
                path_from_proto(p).map_err(|_| Status::invalid_argument("chemin invalide"))?;
            if prefix
                .as_ref()
                .is_some_and(|x| x.origin.as_ref().is_some_and(|o| !o.is_empty()))
                && path.origin.as_ref().is_some_and(|o| !o.is_empty())
            {
                return Err(Status::invalid_argument(
                    "origine présente dans le préfixe et le chemin",
                ));
            }
            if self.config.quirks.origin_mandatory
                && prefix.as_ref().and_then(|p| p.origin.as_ref()).is_none()
                && path.origin.is_none()
            {
                return Err(Status::invalid_argument("origine obligatoire absente"));
            }
            let full = prefix
                .as_ref()
                .map(|x| x.concatenate(&path))
                .unwrap_or_else(|| path.clone());
            if let Some(effect) = self.failure_path(RpcGnmi::Get, &full) {
                match effect {
                    GnmiEffect::Status { code, message } => {
                        self.decision(
                            number_value,
                            SimulatedDecision::Status {
                                code,
                                applied_one: false,
                            },
                        );
                        return Err(Status::new(tonic::Code::from_i32(code), message));
                    }
                    GnmiEffect::Timeout(d) => tokio::time::sleep(d).await,
                    GnmiEffect::Silent => {
                        self.decision(number_value, SimulatedDecision::Quiet);
                        std::future::pending::<()>().await;
                    }
                    GnmiEffect::CutConnection | GnmiEffect::RefuseConnection => {
                        self.decision(number_value, SimulatedDecision::Severed { applied_one: false });
                        return Err(Status::unavailable("connexion coupée"));
                    }
                    _ => {}
                }
            }
            let origin = full
                .origin
                .clone()
                .unwrap_or_else(|| self.config.origin_by_default.clone());
            let root = data
                .get(&origin)
                .ok_or_else(|| Status::not_found("origine inconnue"))?;
            let expanded = expand_json(root, &full.elements)?;
            if expanded.is_empty() {
                return Err(Status::not_found("chemin inconnu"));
            }
            let schema = self.config.schemas.get(&origin);
            let mut updates = Vec::new();
            for (mut actual_path, mut value) in expanded {
                if self.config.defaults.reading_reordered
                    && let Value::Array(items) = &mut value
                    && !items.is_empty()
                {
                    let counter = self
                        .counters
                        .lock()
                        .ok()
                        .and_then(|c| c.get(&RpcGnmi::Get).copied())
                        .unwrap_or(0);
                    let rotation = counter as usize % items.len();
                    items.rotate_left(rotation);
                }
                let mut filter_path = actual_path.clone();
                let prefix_len = prefix.as_ref().map_or(0, |p| p.elements.len());
                if prefix_len <= actual_path.len() {
                    actual_path.drain(..prefix_len);
                }
                let val = filter_json_type(
                    &value,
                    &mut filter_path,
                    schema,
                    match r.r#type {
                        1 => ControlDataType::Config,
                        2 => ControlDataType::State,
                        3 => ControlDataType::Operational,
                        _ => ControlDataType::All,
                    },
                    self.config.mode_datastore == ModeDatastore::ReflectedState,
                );
                let Some(val) = val else { continue };
                let bytes = serde_json::to_vec(&val)
                    .map_err(|_| Status::internal("sérialisation JSON impossible"))?;
                let typed = if enc_short == proto::Encoding::Json {
                    proto::typed_value::Value::JsonVal(bytes)
                } else {
                    proto::typed_value::Value::JsonIetfVal(bytes)
                };
                updates.push(proto::Update {
                    path: Some(path_to_proto(&ControlPath {
                        origin: path.origin.clone(),
                        elements: actual_path,
                    })),
                    val: Some(proto::TypedValue { value: Some(typed) }),
                    duplicates: 0,
                });
            }
            if updates.is_empty() {
                return Err(Status::not_found(
                    "aucune feuille ne correspond au type demandé",
                ));
            }
            notifications.push(proto::Notification {
                timestamp: self.config.timestamp_fixed_ns.unwrap_or_else(now_ns),
                prefix: prefix_proto.clone(),
                update: updates,
                delete: vec![],
                atomic: false,
            });
        }
        Ok(Response::new(proto::GetResponse {
            notification: notifications,
            error: None,
        }))
    }
    async fn set(
        &self,
        request: Request<proto::SetRequest>,
    ) -> Result<Response<proto::SetResponse>, Status> {
        if self.stopping.load(Ordering::Relaxed) {
            return Err(Status::unavailable("simulateur arrêté"));
        }
        let authenticated = auth(&request, &self.config);
        let number_value = self.capture(
            RpcGnmi::Set,
            request.get_ref().encode_to_vec(),
            request.metadata(),
            authenticated.is_ok(),
        );
        if let Err(status) = authenticated {
            self.decision(
                number_value,
                SimulatedDecision::Status {
                    code: status.code() as i32,
                    applied_one: false,
                },
            );
            return Err(status);
        }
        if request.get_ref().encoded_len() > self.config.limits.message_max {
            self.decision(
                number_value,
                SimulatedDecision::Status {
                    code: 8,
                    applied_one: false,
                },
            );
            return Err(Status::resource_exhausted("message Set trop grand"));
        }
        let mut after_application = None;
        if let Some(effect) = self.failure(RpcGnmi::Set, None) {
            match effect {
                GnmiEffect::Status { code, message } => {
                    self.decision(
                        number_value,
                        SimulatedDecision::Status {
                            code,
                            applied_one: false,
                        },
                    );
                    return Err(Status::new(tonic::Code::from_i32(code), message));
                }
                GnmiEffect::Silent => {
                    self.decision(number_value, SimulatedDecision::Quiet);
                    std::future::pending::<()>().await;
                }
                GnmiEffect::Timeout(d) => tokio::time::sleep(d).await,
                GnmiEffect::CutConnection | GnmiEffect::RefuseConnection => {
                    self.decision(number_value, SimulatedDecision::Severed { applied_one: false });
                    return Err(Status::unavailable("connexion coupée"));
                }
                post @ (GnmiEffect::StatusAfterApplication { .. }
                | GnmiEffect::CutAfterApply) => after_application = Some(post),
                _ => {}
            }
        }
        self.timeout(0).await;
        let r = request.into_inner();
        let count = r
            .delete
            .len()
            .saturating_add(r.replace.len())
            .saturating_add(r.update.len())
            .saturating_add(r.union_replace.len());
        if count > self.config.limits.max_paths {
            self.decision(
                number_value,
                SimulatedDecision::Status {
                    code: 3,
                    applied_one: false,
                },
            );
            return Err(Status::invalid_argument("trop d'opérations dans Set"));
        }
        if self.config.mode_datastore == ModeDatastore::ReadOnly {
            self.decision(
                number_value,
                SimulatedDecision::Status {
                    code: 7,
                    applied_one: false,
                },
            );
            return Err(Status::permission_denied("magasin en lecture seule"));
        }
        let prefix = r
            .prefix
            .map(prefix_from_proto)
            .transpose()
            .map_err(|_| {
                self.decision(
                    number_value,
                    SimulatedDecision::Status {
                        code: 3,
                        applied_one: false,
                    },
                );
                Status::invalid_argument("préfixe invalide")
            })?;
        if count == 0 {
            self.decision(number_value, SimulatedDecision::Processed);
            return Ok(Response::new(proto::SetResponse {
                prefix: prefix.as_ref().map(prefix_to_proto),
                response: vec![],
                message: None,
                timestamp: self.config.timestamp_fixed_ns.unwrap_or_else(now_ns),
            }));
        }
        let _guard = self.lock_set.lock().await;
        let mut data = self.data.write().await;
        let mut working = data.clone();
        let mut results = Vec::new();
        let ops: Vec<_> = r
            .delete
            .into_iter()
            .map(|p| (0_i32, Some(p), None))
            .chain(r.replace.into_iter().map(|u| (1_i32, u.path, u.val)))
            .chain(r.update.into_iter().map(|u| (2_i32, u.path, u.val)))
            // The light store does not aggregate lists: UNION_REPLACE follows UPDATE semantics.
            .chain(r.union_replace.into_iter().map(|u| (3_i32, u.path, u.val)))
            .collect();
        let mut failure = None;
        let mut index_lists = IndexListsJson::new();
        for (rank, (op, p, raw_value)) in ops.iter().cloned().enumerate() {
            let raw_path = p.clone();
            let result = async {
                let path = path_from_proto(
                    p.ok_or_else(|| Status::invalid_argument("chemin Set absent"))?,
                )
                .map_err(|_| Status::invalid_argument("chemin invalide"))?;
                if prefix
                    .as_ref()
                    .and_then(|p| p.origin.as_ref())
                    .is_some_and(|o| !o.is_empty())
                    && path.origin.as_ref().is_some_and(|o| !o.is_empty())
                {
                    return Err(Status::invalid_argument(
                        "origine présente dans le préfixe et le chemin",
                    ));
                }
                if self.config.quirks.origin_mandatory
                    && prefix.as_ref().and_then(|p| p.origin.as_ref()).is_none()
                    && path.origin.is_none()
                {
                    return Err(Status::invalid_argument("origine obligatoire absente"));
                }
                let full = prefix
                    .as_ref()
                    .map(|x| x.concatenate(&path))
                    .unwrap_or_else(|| path.clone());
                if let Some(effect) = self.failure_path(RpcGnmi::Set, &full) {
                    match effect {
                        GnmiEffect::Status { code, message } => {
                            return Err(Status::new(tonic::Code::from_i32(code), message));
                        }
                        GnmiEffect::Timeout(d) => tokio::time::sleep(d).await,
                        GnmiEffect::Silent => std::future::pending::<()>().await,
                        _ => return Err(Status::unavailable("connexion coupée")),
                    }
                }
                if full.elements.is_empty() {
                    return Err(Status::invalid_argument("chemin vide"));
                }
                let origin = full
                    .origin
                    .clone()
                    .unwrap_or_else(|| self.config.origin_by_default.clone());
                let schema = self.config.schemas.get(&origin);
                if op != 0
                    && let Some(schema) = schema
                {
                    validate_key_lists(schema, &full.elements)?;
                }
                let value = if op == 0 {
                    None
                } else {
                    let raw =
                        raw_value.ok_or_else(|| Status::invalid_argument("valeur absente"))?;
                    if let Some(proto::typed_value::Value::JsonIetfVal(_)) = raw.value.as_ref()
                        && !self.config.encodings.contains(&ControlEncoding::JsonIetf)
                    {
                        return Err(Status::unimplemented(
                            "encodage JSON_IETF non pris en charge",
                        ));
                    }
                    let entier64 = schema.is_some_and(|s| {
                        schema_leaf(s, &full.elements)
                            .is_some_and(|f| matches!(f.leaf_type, LeafType::Entier64 { .. }))
                    });
                    let integer_scalar = matches!(
                        raw.value.as_ref(),
                        Some(
                            proto::typed_value::Value::IntVal(_)
                                | proto::typed_value::Value::UintVal(_)
                        )
                    );
                    let mut value = proto_value(raw)?;
                    if entier64 && integer_scalar {
                        if let Some(n) = value.as_i64() {
                            value = Value::String(n.to_string());
                        } else if let Some(n) = value.as_u64() {
                            value = Value::String(n.to_string());
                        }
                    }
                    if !validate_depth(&value, self.config.limits.json_max_depth, 0) {
                        return Err(Status::resource_exhausted(
                            "profondeur JSON maximale dépassée",
                        ));
                    }
                    if let Some(schema) = schema {
                        validate_value(schema, &full.elements, &value)?;
                    }
                    if let Some(keys) = full.elements.last().map(|e| &e.keys) {
                        for (key, expected) in keys {
                            if value.get(key).and_then(key_text).as_deref()
                                != Some(expected.as_str())
                            {
                                return Err(Status::invalid_argument(format!(
                                    "clé {key} contredite dans {}",
                                    full
                                )));
                            }
                        }
                    }
                    Some(value)
                };
                let root = working
                    .entry(origin)
                    .or_insert(Value::Object(Default::default()));
                if op == 0
                    && full.elements.iter().any(|e| {
                        e.name == "*" || e.name == "..." || e.keys.values().any(|v| v == "*")
                    })
                {
                    let expanded = expand_json(root, &full.elements)?;
                    for (actual, _) in expanded {
                        let _ = json_update(root, &actual, None, false);
                    }
                    return Ok(proto::UpdateResult {
                        timestamp: 0,
                        path: Some(path_to_proto(&path)),
                        message: None,
                        op: 1,
                    });
                }
                let mut effective_value = value;
                if op == 0
                    && self.config.defaults.incomplete_deletion
                    && schema.is_some_and(|s| {
                        s.lists.iter().any(|l| {
                            ControlPath::parse(&l.path).ok().is_some_and(|p| {
                                p.elements.len() == full.elements.len()
                                    && p.elements
                                        .iter()
                                        .zip(&full.elements)
                                        .all(|(a, b)| a.name == b.name)
                            })
                        })
                    })
                {
                    let mut keys = serde_json::Map::new();
                    if let Some(last) = full.elements.last() {
                        for (k, v) in &last.keys {
                            keys.insert(k.clone(), Value::String(v.clone()));
                        }
                    }
                    effective_value = Some(Value::Object(keys));
                }
                if !json_update_indexed(
                    root,
                    &full.elements,
                    effective_value,
                    op == 1,
                    &mut index_lists,
                ) {
                    return Err(Status::invalid_argument(format!(
                        "chemin invalide : {full}"
                    )));
                }
                Ok(proto::UpdateResult {
                    timestamp: 0,
                    path: Some(path_to_proto(&path)),
                    message: None,
                    op: match op {
                        0 => 1,
                        1 => 2,
                        2 => 3,
                        _ => 4,
                    },
                })
            }
            .await;
            match result {
                Ok(r) => results.push(r),
                Err(e) => {
                    failure = Some((e, rank, op, raw_path));
                    break;
                }
            }
        }
        if let Some((status, rank, op, path)) = failure {
            if self.config.defaults.set_non_atomic {
                *data = working;
                let _ = self.events.send(());
            }
            self.decision(
                number_value,
                SimulatedDecision::Status {
                    code: status.code() as i32,
                    applied_one: self.config.defaults.set_non_atomic,
                },
            );
            if self.config.quirks.details_set_precise {
                let code = status.code() as i32;
                let operations = ops
                    .iter()
                    .enumerate()
                    .map(|(i, (kind, path, _))| DetailOperationProto {
                        operation: match kind {
                            0 => 1,
                            1 => 2,
                            2 => 3,
                            _ => 4,
                        },
                        path: path.clone(),
                        code: if i == rank { code } else { 10 },
                        message: if i == rank {
                            status.message().to_owned()
                        } else {
                            "opération annulée".to_string()
                        },
                    })
                    .collect();
                let detail = DetailsSetProto { operations }.encode_to_vec();
                let kind = match op {
                    0 => "delete",
                    1 => "replace",
                    2 => "update",
                    _ => "union_replace",
                };
                let path = path
                    .and_then(|p| path_from_proto(p).ok())
                    .map(|p| p.to_string())
                    .unwrap_or_default();
                let message = format!(
                    "opération {}/{} : {kind} {path} : {}",
                    rank + 1,
                    ops.len(),
                    status.message()
                );
                return Err(Status::with_details(status.code(), message, detail.into()));
            }
            return Err(status);
        }
        *data = working;
        drop(data);
        let _ = self.events.send(());
        if let Some(effect) = after_application {
            match effect {
                GnmiEffect::StatusAfterApplication { code, message } => {
                    self.decision(
                        number_value,
                        SimulatedDecision::Status {
                            code,
                            applied_one: true,
                        },
                    );
                    return Err(Status::new(tonic::Code::from_i32(code), message));
                }
                GnmiEffect::CutAfterApply => {
                    self.decision(number_value, SimulatedDecision::Severed { applied_one: true });
                    return Err(Status::unavailable("connexion coupée après application"));
                }
                _ => {}
            }
        }
        self.decision(number_value, SimulatedDecision::Processed);
        Ok(Response::new(proto::SetResponse {
            prefix: prefix.as_ref().map(prefix_to_proto),
            response: results,
            message: None,
            timestamp: self.config.timestamp_fixed_ns.unwrap_or_else(now_ns),
        }))
    }
    type SubscribeStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::SubscribeResponse, Status>>;
    async fn subscribe(
        &self,
        request: Request<tonic::Streaming<proto::SubscribeRequest>>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        if self.stopping.load(Ordering::Relaxed) {
            return Err(Status::unavailable("simulateur arrêté"));
        }
        let authenticated = auth(&request, &self.config);
        let number_value = self.capture(
            RpcGnmi::Subscribe,
            Vec::new(),
            request.metadata(),
            authenticated.is_ok(),
        );
        if let Err(status) = authenticated {
            self.decision(
                number_value,
                SimulatedDecision::Status {
                    code: status.code() as i32,
                    applied_one: false,
                },
            );
            return Err(status);
        }
        let metadata = request.metadata().clone();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let state = self.clone();
        tokio::spawn(async move {
            let mut input = request.into_inner();
            let Ok(Some(first)) = input.message().await else {
                return;
            };
            if first.encoded_len() > state.config.limits.message_max {
                let _ = tx
                    .send(Err(Status::resource_exhausted(
                        "message Subscribe trop grand",
                    )))
                    .await;
                return;
            }
            let Some(proto::subscribe_request::Request::Subscribe(list)) = first.request else {
                let _ = tx
                    .send(Err(Status::invalid_argument("SubscriptionList attendue")))
                    .await;
                return;
            };
            let invalid = if list.subscription.is_empty() {
                Some("liste d'abonnements vide")
            } else if list.subscription.len() > state.config.limits.max_paths {
                Some("trop d'abonnements")
            } else if !matches!(list.mode, 0..=2) {
                Some("mode Subscribe inconnu")
            } else if list
                .prefix
                .clone()
                .is_some_and(|p| prefix_from_proto(p).is_err())
                || list.subscription.iter().any(|s| {
                    s.path
                        .clone()
                        .is_none_or(|p| path_from_proto(p).is_err())
                })
            {
                Some("chemin d'abonnement invalide")
            } else if list
                .subscription
                .iter()
                .any(|s| s.mode == proto::SubscriptionMode::OnChange as i32)
                && !state.config.subscribe.on_change
            {
                Some("ON_CHANGE non pris en charge")
            } else if list.subscription.iter().any(|s| {
                s.mode == proto::SubscriptionMode::Sample as i32
                    && s.sample_interval > 0
                    && s.sample_interval < state.config.subscribe.interval_min.as_nanos() as u64
            }) {
                Some("intervalle SAMPLE inférieur au minimum")
            } else if list.subscription.iter().any(|s| {
                s.heartbeat_interval > 0
                    && s.heartbeat_interval
                        < state.config.subscribe.interval_min.as_nanos() as u64
            }) {
                Some("heartbeat inférieur au minimum")
            } else if list.subscription.iter().any(|s| !matches!(s.mode, 0..=2)) {
                Some("mode d'abonnement inconnu")
            } else {
                None
            };
            if let Some(message) = invalid {
                let _ = tx.send(Err(Status::invalid_argument(message))).await;
                return;
            }
            if state.flow.fetch_add(1, Ordering::Relaxed) >= state.config.limits.flow_max {
                state.flow.fetch_sub(1, Ordering::Relaxed);
                let _ = tx
                    .send(Err(Status::resource_exhausted(
                        "nombre maximal de flux dépassé",
                    )))
                    .await;
                return;
            }
            let _flow_guard = ActiveConnection(state.flow.clone());
            let outage_after = state.failure(RpcGnmi::Subscribe, None).and_then(|e| match e {
                GnmiEffect::CutFlowAfter(n) => Some(n),
                GnmiEffect::Status { code, message } => {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Err(Status::new(tonic::Code::from_i32(code), message)))
                            .await;
                    });
                    Some(0)
                }
                _ => None,
            });
            let mut previous_entries = match subscription_values(&state, &list).await {
                Ok(values) => values,
                Err(status) => {
                    let _ = tx.send(Err(status)).await;
                    return;
                }
            };
            let mut notifications_count = 0usize;
            if list.mode != proto::subscription_list::Mode::Poll as i32 && !list.updates_only {
                for notification in previous_entries.iter().cloned() {
                    if notification.encoded_len() > state.config.limits.queue_flow_bytes_max {
                        let _ = tx
                            .send(Err(Status::resource_exhausted(
                                "file Subscribe en octets dépassée",
                            )))
                            .await;
                        return;
                    }
                    if tx
                        .send(Ok(proto::SubscribeResponse {
                            response: Some(proto::subscribe_response::Response::Update(
                                notification,
                            )),
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    notifications_count += 1;
                    if outage_after.is_some_and(|n| n > 0 && notifications_count >= n) {
                        let _ = tx
                            .send(Err(Status::unavailable(
                                "flux coupé par une panne programmée",
                            )))
                            .await;
                        return;
                    }
                }
            }
            if list.mode != proto::subscription_list::Mode::Poll as i32
                && tx
                    .send(Ok(proto::SubscribeResponse {
                        response: Some(proto::subscribe_response::Response::SyncResponse(true)),
                    }))
                    .await
                    .is_err()
            {
                return;
            }
            if list.mode == proto::subscription_list::Mode::Once as i32 {
                return;
            }
            let mut events = state.events.subscribe();
            let mut interval = Duration::from_secs(60);
            for s in &list.subscription {
                if s.mode == proto::SubscriptionMode::Sample as i32 {
                    let d = if s.sample_interval == 0 {
                        state.config.subscribe.interval_min
                    } else {
                        Duration::from_nanos(s.sample_interval)
                    };
                    interval = interval.min(d);
                }
                if s.heartbeat_interval > 0 {
                    interval = interval.min(Duration::from_nanos(s.heartbeat_interval));
                }
            }
            let mut tick = tokio::time::interval(interval.max(Duration::from_millis(1)));
            tick.tick().await;
            loop {
                let triggering = if list.mode == proto::subscription_list::Mode::Poll as i32 {
                    match input.message().await {
                        Ok(Some(m)) => {
                            if m.encoded_len() > state.config.limits.message_max {
                                let _ = tx
                                    .send(Err(Status::resource_exhausted(
                                        "message Subscribe trop grand",
                                    )))
                                    .await;
                                return;
                            }
                            state.capture(RpcGnmi::Subscribe, m.encode_to_vec(), &metadata, true);
                            match m.request {
                                Some(proto::subscribe_request::Request::Poll(_)) => true,
                                _ => {
                                    let _ = tx
                                        .send(Err(Status::invalid_argument(
                                            "Poll attendu sur ce flux",
                                        )))
                                        .await;
                                    return;
                                }
                            }
                        }
                        _ => return,
                    }
                } else {
                    tokio::select! {
                        msg=input.message()=>match msg {
                            Ok(Some(m)) => {
                                if m.encoded_len() > state.config.limits.message_max {
                                    let _ = tx.send(Err(Status::resource_exhausted("message Subscribe trop grand"))).await;
                                    return;
                                }
                                state.capture(RpcGnmi::Subscribe, m.encode_to_vec(), &metadata, true);
                                let _ = tx.send(Err(Status::invalid_argument("message Subscribe inattendu sur ce flux"))).await;
                                return;
                            },
                            _ => return,
                        },
                        event=events.recv()=>event.is_ok(),
                        _=tick.tick()=>true,
                    }
                };
                if !triggering {
                    continue;
                }
                let common = match subscription_values(&state, &list).await {
                    Ok(values) => values,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        return;
                    }
                };
                for (i, current) in common.iter().enumerate() {
                    let previous = previous_entries.get(i).cloned().unwrap_or_default();
                    let sub = &list.subscription[i];
                    let mode = if sub.mode == proto::SubscriptionMode::TargetDefined as i32 {
                        let text = sub
                            .path
                            .as_ref()
                            .and_then(|p| p.elem.last())
                            .map(|e| e.name.as_str())
                            .unwrap_or("");
                        if text == "state" {
                            proto::SubscriptionMode::Sample as i32
                        } else {
                            proto::SubscriptionMode::OnChange as i32
                        }
                    } else {
                        sub.mode
                    };
                    let difference = filter_changes(&previous, current);
                    let change = !difference.update.is_empty() || !difference.delete.is_empty();
                    let notification = if list.mode == proto::subscription_list::Mode::Poll as i32 {
                        Some(current.clone())
                    } else if mode == proto::SubscriptionMode::OnChange as i32 {
                        change.then_some(difference)
                    } else if !sub.suppress_redundant || change || sub.heartbeat_interval > 0 {
                        Some(current.clone())
                    } else {
                        None
                    };
                    if let Some(notification) = notification {
                        if notification.update.is_empty() && notification.delete.is_empty() {
                            continue;
                        }
                        if notification.encoded_len() > state.config.limits.queue_flow_bytes_max {
                            let _ = tx
                                .send(Err(Status::resource_exhausted(
                                    "file Subscribe en octets dépassée",
                                )))
                                .await;
                            return;
                        }
                        if tx
                            .send(Ok(proto::SubscribeResponse {
                                response: Some(proto::subscribe_response::Response::Update(
                                    notification,
                                )),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        notifications_count += 1;
                        if outage_after.is_some_and(|n| n > 0 && notifications_count >= n) {
                            let _ = tx
                                .send(Err(Status::unavailable(
                                    "flux coupé par une panne programmée",
                                )))
                                .await;
                            return;
                        }
                    }
                }
                previous_entries = common;
                if list.mode == proto::subscription_list::Mode::Poll as i32
                    && tx
                        .send(Ok(proto::SubscribeResponse {
                            response: Some(proto::subscribe_response::Response::SyncResponse(true)),
                        }))
                        .await
                        .is_err()
                {
                    return;
                }
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }
}

#[expect(clippy::result_large_err)] // The decoder provides the gRPC status directly.
fn proto_value(v: proto::TypedValue) -> Result<Value, Status> {
    use proto::typed_value::Value as V;
    match v
        .value
        .ok_or_else(|| Status::invalid_argument("TypedValue vide"))?
    {
        V::JsonIetfVal(b) | V::JsonVal(b) => {
            serde_json::from_slice(&b).map_err(|_| Status::invalid_argument("JSON invalide"))
        }
        V::StringVal(s) | V::AsciiVal(s) => Ok(Value::String(s)),
        V::IntVal(n) => Ok(Value::Number(n.into())),
        V::UintVal(n) => serde_json::Number::from_u128(n as u128)
            .map(Value::Number)
            .ok_or_else(|| Status::invalid_argument("entier hors limites")),
        V::BoolVal(b) => Ok(Value::Bool(b)),
        _ => Err(Status::invalid_argument("TypedValue non pris en charge")),
    }
}
fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn fingerprint_pem(pem: &str) -> String {
    use sha2::{Digest, Sha256};
    let encoded: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let bytes = decoder_base64(&encoded).unwrap_or_default();
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn certificate_der_pem(pem: &str) -> Option<Vec<u8>> {
    if pem.len() > 1_000_000 {
        return None;
    }
    let mut output = Vec::with_capacity(pem.len().saturating_mul(3) / 4);
    let mut accumulator = 0_u32;
    let mut bits = 0_u8;
    let mut padding = false;
    for byte in pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .flat_map(str::bytes)
    {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            padding = true;
            continue;
        }
        if padding {
            return None;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
            accumulator &= (1_u32 << bits).saturating_sub(1);
        }
    }
    (!output.is_empty()).then_some(output)
}

fn decoder_base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut accent = 0u32;
    let mut bits = 0u8;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        accent = (accent << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((accent >> bits) & 255) as u8);
        }
    }
    Some(out)
}

/// Entry point of the gNMI simulator.
#[derive(Debug)]
pub struct GnmiSimulator;

impl GnmiSimulator {
    /// Starts a simulator: TCP listener, TLS (TLS 1.2 minimum, ALPN `h2`), gNMI service.
    ///
    /// Checks the configuration first ([`ConfigGnmiSimulator::verify`]). Output: the
    /// handle that queries and stops it. Deviation from
    /// the package text (`start(config) -> Result<Self>`): `start` is on `GnmiSimulator` and returns
    /// the handle, like `Simulator::start` of NETCONF.
    ///
    /// Errors: [`TestkitError::Configuration`], [`TestkitError::Tls`], [`TestkitError::Listen`].
    ///
    /// ```no_run
    /// use nos_testkit::sim_gnmi::{ConfigGnmiSimulator, GnmiSimulator};
    /// # async fn f(config: ConfigGnmiSimulator) -> Result<(), nos_testkit::sim_gnmi::TestkitError> {
    /// let sim = GnmiSimulator::start(config).await?;
    /// println!("écoute sur {}", sim.address());
    /// sim.stop().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn start(
        config: ConfigGnmiSimulator,
    ) -> Result<GnmiSimulatorHandle, TestkitError> {
        config.verify()?;
        let listener = tokio::net::TcpListener::bind(config.listen)
            .await
            .map_err(|e| TestkitError::Listen {
                address: config.listen,
                reason: e.to_string(),
            })?;
        let address = listener.local_addr().map_err(|e| TestkitError::Listen {
            address: config.listen,
            reason: e.to_string(),
        })?;
        let mut tls = tonic::transport::ServerTlsConfig::new().identity(
            tonic::transport::Identity::from_pem(
                config.tls.chain_pem.as_bytes(),
                config.tls.private_key_pem.value().as_bytes(),
            ),
        );
        if let Some(ca) = &config.tls.client_pem_authorities {
            tls = tls
                .client_ca_root(tonic::transport::Certificate::from_pem(ca.as_bytes()))
                .client_auth_optional(!config.tls.client_requires);
        }
        let (events, _) = broadcast::channel(256);
        let initial_failures = config.behaviors.outages.clone();
        let state = GnmiState {
            data: Arc::new(RwLock::new(config.data_initial.clone())),
            config: Arc::new(config.clone()),
            lock_set: Arc::new(Mutex::new(())),
            log: Arc::new(std::sync::Mutex::new(Vec::new())),
            counters: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            events: events,
            number_value: Arc::new(std::sync::Mutex::new(0)),
            outages: Arc::new(std::sync::Mutex::new(ActiveFailures {
                exhausted_all: vec![false; initial_failures.len()],
                rules: initial_failures,
                requests: 0,
                connections: 0,
            })),
            connections: Arc::new(AtomicUsize::new(0)),
            flow: Arc::new(AtomicUsize::new(0)),
            stopping: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving_state = state.clone();
        let max_connections = config.limits.max_connections;
        let message_max = config.limits.message_max;
        let tls_timeout = config.limits.tls_handshake_timeout;
        let inactivity_timeout = config.limits.inactivity_timeout;
        let task = tokio::spawn(async move {
            let count = serving_state.connections.clone();
            let state_accept = serving_state.clone();
            let incoming = TcpListenerStream::new(listener)
                .then(move |socket| {
                    let count = count.clone();
                    let state_accept = state_accept.clone();
                    async move {
                        let Ok(socket) = socket else { return None };
                        if activate_nodelay(&socket).is_err() {
                            return None;
                        }
                        if state_accept.refuse_connection() {
                            return None;
                        }
                        if count.fetch_add(1, Ordering::Relaxed) >= max_connections {
                            count.fetch_sub(1, Ordering::Relaxed);
                            return None;
                        }
                        Some(Ok::<TcpFlow, std::io::Error>(TcpFlow::new(
                            socket,
                            count,
                            tls_timeout,
                            inactivity_timeout,
                        )))
                    }
                })
                .filter_map(|socket| socket);
            if let Ok(mut server) = tonic::transport::Server::builder().tls_config(tls) {
                let _ = server
                    .add_service(
                        proto::g_nmi_server::GNmiServer::new(serving_state)
                            // Tonic returns OUT_OF_RANGE before entering the service when its
                            // limit is lower than the message; keeping its limit at least at 4
                            // MiB lets the application check return RESOURCE_EXHAUSTED.
                            .max_decoding_message_size(message_max.max(4 * 1024 * 1024)),
                    )
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = stopped.await;
                    })
                    .await;
            }
        });
        let fingerprint = fingerprint_pem(&config.tls.chain_pem);
        Ok(GnmiSimulatorHandle {
            name: config.name.clone(),
            address,
            state: state,
            fingerprint,
            stopping: Some(stop),
            task: Some(task),
        })
    }
}

/// Handle of a started gNMI simulator (`Send + Sync`).
pub struct GnmiSimulatorHandle {
    name: String,
    address: SocketAddr,
    state: GnmiState,
    fingerprint: String,
    stopping: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl fmt::Debug for GnmiSimulatorHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoigneeSimulateurGnmi")
            .field("nom", &self.name)
            .field("adresse", &self.address)
            .finish()
    }
}

impl GnmiSimulatorHandle {
    /// Name of the simulator.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Actual listen address (the port chosen if the configuration asked for port 0).
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// SHA-256 fingerprint of the served certificate (DER), 64 lowercase hexadecimal digits.
    pub fn fingerprint_certificate(&self) -> String {
        self.fingerprint.clone()
    }

    /// Copy of the log of received requests, from
    /// oldest to newest. Empty if `write_log` is false.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_gnmi::GnmiSimulatorHandle) {
    /// let sets = sim
    ///     .log_requests()
    ///     .into_iter()
    ///     .filter(|r| r.rpc == nos_testkit::sim_gnmi::RpcGnmi::Set)
    ///     .count();
    /// println!("{sets} Set reçu(s)");
    /// # }
    /// ```
    pub fn log_requests(&self) -> Vec<CapturedGnmiRequest> {
        self.state
            .log
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Empties the log (numbering continues).
    pub fn clear_log(&self) {
        if let Ok(mut g) = self.state.log.lock() {
            g.clear();
        }
    }

    /// Current data of an origin (empty key: no origin), or `None` if it does not exist.
    pub fn data(&self, origin: &str) -> Option<Value> {
        let start = Instant::now();
        loop {
            if let Ok(guard) = self.state.data.try_read() {
                return guard.get(origin).cloned();
            }
            if start.elapsed() >= Duration::from_secs(5) {
                return None;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Replaces all data of an origin, **out of band** (like a change made on the device console):
    /// open `ON_CHANGE` streams receive the notification.
    pub fn replace_data(&self, origin: &str, data: Value) -> Result<(), TestkitError> {
        let mut data_current = self.lock_write()?;
        data_current.insert(origin.to_owned(), data);
        let _ = self.state.events.send(());
        Ok(())
    }

    /// Writes a value at a path, out of band (see `replace_data`). Used for the `KIT-10`
    /// check (detection of out-of-band drift). The path is validated like
    /// that of a `update`. Takes the **same lock** as a `Set`: two `Set`, or a `Set` and
    /// an out-of-band write, are **serialized** (the copy is taken under the
    /// lock, the exchange done under the lock): no update is lost.
    #[expect(clippy::result_large_err)] // Validation reuses the gRPC errors of the Set.
    pub fn write_out_of_band(
        &self,
        path: &ControlPath,
        value: Value,
    ) -> Result<(), TestkitError> {
        let origin = path
            .origin
            .as_deref()
            .unwrap_or(&self.state.config.origin_by_default)
            .to_owned();
        if path.elements.is_empty() {
            return Err(protocol_error("chemin hors bande vide"));
        }
        if let Some(schema) = self.state.config.schemas.get(&origin) {
            validate_key_lists(schema, &path.elements)
                .and_then(|_| validate_value(schema, &path.elements, &value))
                .map_err(|e| protocol_error(e.message()))?;
        }
        let mut data = self.lock_write()?;
        let root = data
            .entry(origin)
            .or_insert(Value::Object(Default::default()));
        if json_update(root, &path.elements, Some(value), false) {
            let _ = self.state.events.send(());
            Ok(())
        } else {
            Err(protocol_error("chemin hors bande invalide"))
        }
    }

    /// Deletes a path, out of band (no error if absent).
    pub fn delete_out_of_band(&self, path: &ControlPath) -> Result<(), TestkitError> {
        let origin = path
            .origin
            .as_deref()
            .unwrap_or(&self.state.config.origin_by_default)
            .to_owned();
        let mut data = self.lock_write()?;
        let root = data
            .entry(origin)
            .or_insert(Value::Object(Default::default()));
        if json_update(root, &path.elements, None, false) {
            let _ = self.state.events.send(());
            Ok(())
        } else {
            Err(protocol_error("chemin hors bande invalide"))
        }
    }

    fn lock_write(
        &self,
    ) -> Result<tokio::sync::RwLockWriteGuard<'_, BTreeMap<String, Value>>, TestkitError> {
        let start = Instant::now();
        loop {
            if let Ok(guard) = self.state.data.try_write() {
                return Ok(guard);
            }
            if start.elapsed() >= Duration::from_secs(5) {
                return Err(protocol_error("délai d'attente du magasin dépassé"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Replaces the list of hot failures (the counters restart from zero).
    pub fn define_failures(&self, outages: Vec<GnmiFailure>) {
        if let Ok(mut active_set) = self.state.outages.lock() {
            active_set.exhausted_all = vec![false; outages.len()];
            active_set.rules = outages;
            active_set.requests = 0;
            active_set.connections = 0;
        }
    }

    /// Number of requests received for an RPC since start-up (emptying the log does not erase them).
    pub fn counter_requests(&self, rpc: RpcGnmi) -> u64 {
        self.state
            .counters
            .lock()
            .ok()
            .and_then(|g| g.get(&rpc).copied())
            .unwrap_or(0)
    }

    /// Number of TLS connections currently open.
    pub fn open_connections(&self) -> usize {
        self.state.connections.load(Ordering::Relaxed)
    }

    /// Number of open `Subscribe` streams at this moment.
    pub fn flows_open(&self) -> usize {
        self.state.flow.load(Ordering::Relaxed)
    }

    /// Stops the simulator: closes the listener, the connections and the streams.
    pub async fn stop(mut self) {
        self.state.stopping.store(true, Ordering::Relaxed);
        if let Some(tx) = self.stopping.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

// ---------------------------------------------------------------------------
// Control client
// ---------------------------------------------------------------------------

/// How the client verifies the server certificate. There
/// is **no** option that does not verify (`gNMI-spec-3.1-MUST-1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsControlVerification {
    /// Chain to this authority only (PEM), name and dates verified. No system root.
    Authority(String),
    /// Equality of the SHA-256 fingerprint of the leaf certificate (64 hexadecimal digits) and dates;
    /// the name is not checked. For an external target with a self-signed certificate.
    Fingerprint(String),
}

/// Connection parameters of the control client.
///
/// `Debug` shows no secret.
///
/// ```
/// use nos_testkit::sim_gnmi::{GnmiControlParameters, TlsControlVerification};
/// let p = GnmiControlParameters::new(
///     "127.0.0.1:6030".parse().unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 6030))),
///     "localhost",
///     TlsControlVerification::Fingerprint("0".repeat(64)),
/// );
/// assert!(p.user.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnmiControlParameters {
    /// Address of the device or simulator.
    pub address: SocketAddr,
    /// Name to check in the certificate (mode `Authority`) and sent as SNI.
    pub tls_name: String,
    /// Certificate verification.
    pub verification: TlsControlVerification,
    /// User name (metadata `username`).
    pub user: Option<String>,
    /// Password (metadata `password`).
    pub password: Option<SecretGnmi>,
    /// Timeout of each operation (connection included). Default: 10 s.
    pub timeout: Duration,
    /// Maximum size of a received message, in bytes. Default: 16 MiB.
    pub message_max: usize,
}

impl GnmiControlParameters {
    /// Parameters without credentials, timeout 10 s, message 16 MiB.
    pub fn new(
        address: SocketAddr,
        tls_name: &str,
        verification: TlsControlVerification,
    ) -> GnmiControlParameters {
        GnmiControlParameters {
            address,
            tls_name: tls_name.to_string(),
            verification,
            user: None,
            password: None,
            timeout: Duration::from_secs(10),
            message_max: 16 * 1024 * 1024,
        }
    }

    /// Adds credentials (call metadata, marked
    /// sensitive: neither traces nor logs see them).
    pub fn with_credentials(
        mut self,
        user: &str,
        password: SecretGnmi,
    ) -> GnmiControlParameters {
        self.user = Some(user.to_string());
        self.password = Some(password);
        self
    }
}

/// gNMI control client (`Send + Sync`): a TLS gRPC channel, `&self` calls.
///
/// It depends on no product crate. It is used to verify the simulator **or
/// an external device** as a black box. It can craft invalid requests (path
/// with empty name, corrupt JSON payload, raw bytes) to stress the target.
/// **Asynchronous only**: a synchronous test starts its own Tokio runtime.
///
/// Each call is bounded by `GnmiControlParameters::timeout`: without a response, it
/// returns [`TestkitError::TimeoutExceeded`]; an error status is returned in [`TestkitError::Status`] (code
/// kept, `set_results` filled if the device gives details).
pub struct GnmiControlClient {
    parameters: GnmiControlParameters,
    client: tokio::sync::Mutex<proto::g_nmi_client::GNmiClient<tonic::transport::Channel>>,
    flow: Arc<std::sync::Mutex<Vec<std::sync::Weak<tokio::task::AbortHandle>>>>,
    senders: Arc<std::sync::Mutex<Vec<std::sync::Weak<SendSubscribeSlot>>>>,
}

impl fmt::Debug for GnmiControlClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientControleGnmi")
            .field("adresse", &self.parameters.address)
            .finish()
    }
}

impl GnmiControlClient {
    fn request<T>(&self, message: T) -> Result<Request<T>, TestkitError> {
        let mut request = Request::new(message);
        if let Some(user) = &self.parameters.user {
            request.metadata_mut().insert(
                "username",
                user.parse()
                    .map_err(|_| configuration_error("nom utilisateur invalide"))?,
            );
        }
        if let Some(pass) = &self.parameters.password {
            request.metadata_mut().insert(
                "password",
                pass.value()
                    .parse()
                    .map_err(|_| configuration_error("secret de connexion invalide"))?,
            );
        }
        Ok(request)
    }
    fn raw_request<T>(&self, message: T, bytes: &[u8]) -> Result<Request<T>, TestkitError> {
        let mut request = self.request(message)?;
        if bytes.len() <= 4_000 {
            let raw = encode_hex(bytes)
                .parse()
                .map_err(|_| configuration_error("octets de requête invalides"))?;
            request.metadata_mut().insert("x-nos-testkit-raw", raw);
        }
        Ok(request)
    }
    /// Opens the channel: TCP, TLS (certificate verified according to `verification`, TLS 1.2 minimum, ALPN `h2`).
    /// Does **not** call `Capabilities` (unlike `ClientGnmi::connect` of `nos-connect`): the testkit must be able to exercise a call without
    /// credentials.
    ///
    /// Errors: [`TestkitError::Tls`] (certificate refused, different
    /// fingerprint, expired, wrong name), [`TestkitError::Transport`], [`TestkitError::TimeoutExceeded`].
    pub async fn connect(
        parameters: GnmiControlParameters,
    ) -> Result<GnmiControlClient, TestkitError> {
        if parameters.timeout.is_zero() || parameters.message_max == 0 {
            return Err(configuration_error("délai ou taille client nul"));
        }
        let channel = match &parameters.verification {
            TlsControlVerification::Authority(ca) => {
                let der = certificate_der_pem(ca).ok_or_else(|| TestkitError::Tls {
                    reason: "autorité PEM invalide".into(),
                })?;
                let mut roots = rustls::RootCertStore::empty();
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|_| TestkitError::Tls {
                        reason: "autorité TLS invalide".into(),
                    })?;
                let mut configuration = rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                configuration.alpn_protocols = vec![b"h2".to_vec()];
                let configuration = Arc::new(configuration);
                let name = rustls::pki_types::ServerName::try_from(parameters.tls_name.clone())
                    .map_err(|_| TestkitError::Tls {
                        reason: "nom TLS invalide".into(),
                    })?;
                let socket = tokio::time::timeout(
                    parameters.timeout,
                    tokio::net::TcpStream::connect(parameters.address),
                )
                .await
                .map_err(|_| TestkitError::TimeoutExceeded {
                    operation: "connexion".into(),
                })?
                .map_err(|e| TestkitError::Transport {
                    reason: e.to_string(),
                })?;
                activate_nodelay(&socket).map_err(|e| TestkitError::Transport {
                    reason: e.to_string(),
                })?;
                let flow = tokio::time::timeout(
                    parameters.timeout,
                    tokio_rustls::TlsConnector::from(configuration.clone())
                        .connect(name.clone(), socket),
                )
                .await
                .map_err(|_| TestkitError::TimeoutExceeded {
                    operation: "négociation TLS".into(),
                })?
                .map_err(|e| TestkitError::Tls {
                    reason: format!("certificat refusé : {e}"),
                })?;
                let ready = Arc::new(tokio::sync::Mutex::new(Some(flow)));
                let ready_connector = ready.clone();
                let connector_configuration = configuration.clone();
                let address = parameters.address;
                let connector = tower::service_fn(move |_| {
                    let ready = ready_connector.clone();
                    let configuration = connector_configuration.clone();
                    let name = name.clone();
                    async move {
                        let flow = if let Some(flow) = ready.lock().await.take() {
                            flow
                        } else {
                            let socket = tokio::net::TcpStream::connect(address).await?;
                            activate_nodelay(&socket)?;
                            tokio_rustls::TlsConnector::from(configuration)
                                .connect(name, socket)
                                .await
                                .map_err(|e| std::io::Error::other(e.to_string()))?
                        };
                        Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(flow))
                    }
                });
                let endpoint = tonic::transport::Endpoint::from_shared(format!(
                    "http://{}",
                    parameters.address
                ))
                .map_err(|_| configuration_error("adresse client invalide"))?
                .timeout(parameters.timeout)
                .connect_timeout(parameters.timeout);
                tokio::time::timeout(
                    parameters.timeout,
                    endpoint.connect_with_connector(connector),
                )
                .await
                .map_err(|_| TestkitError::TimeoutExceeded {
                    operation: "connexion".into(),
                })?
                .map_err(|e| TestkitError::Transport {
                    reason: e.to_string(),
                })?
            }
            TlsControlVerification::Fingerprint(expected_value) => {
                let fingerprint = fingerprint_expected(expected_value)?;
                let provider = rustls::crypto::aws_lc_rs::default_provider();
                let verify = FingerprintVerifier {
                    fingerprint,
                    algorithms: provider.signature_verification_algorithms,
                };
                let mut cfg = rustls::ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verify))
                    .with_no_client_auth();
                cfg.alpn_protocols = vec![b"h2".to_vec()];
                let cfg = Arc::new(cfg);
                let preflight_socket = tokio::time::timeout(
                    parameters.timeout,
                    tokio::net::TcpStream::connect(parameters.address),
                )
                .await
                .map_err(|_| TestkitError::TimeoutExceeded {
                    operation: "connexion TLS".into(),
                })?
                .map_err(|e| TestkitError::Transport {
                    reason: e.to_string(),
                })?;
                activate_nodelay(&preflight_socket).map_err(|e| TestkitError::Transport {
                    reason: e.to_string(),
                })?;
                let preflight_name = rustls::pki_types::ServerName::try_from(
                    parameters.tls_name.clone(),
                )
                .map_err(|_| TestkitError::Tls {
                    reason: "nom TLS invalide".into(),
                })?;
                tokio::time::timeout(
                    parameters.timeout,
                    tokio_rustls::TlsConnector::from(cfg.clone())
                        .connect(preflight_name, preflight_socket),
                )
                .await
                .map_err(|_| TestkitError::TimeoutExceeded {
                    operation: "négociation TLS".into(),
                })?
                .map_err(|e| TestkitError::Tls {
                    reason: format!("certificat refusé : {e}"),
                })?;
                let address = parameters.address;
                let name = parameters.tls_name.clone();
                let endpoint_pin =
                    tonic::transport::Endpoint::from_shared(format!("http://{address}"))
                        .map_err(|_| configuration_error("adresse client invalide"))?
                        .timeout(parameters.timeout)
                        .connect_timeout(parameters.timeout);
                let connector = tower::service_fn(move |_| {
                    let cfg = cfg.clone();
                    let name = name.clone();
                    async move {
                        let socket = tokio::net::TcpStream::connect(address).await?;
                        activate_nodelay(&socket)?;
                        let name = rustls::pki_types::ServerName::try_from(name).map_err(|e| {
                            std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
                        })?;
                        let flow = tokio_rustls::TlsConnector::from(cfg)
                            .connect(name, socket)
                            .await
                            .map_err(|e| std::io::Error::other(e.to_string()))?;
                        Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(flow))
                    }
                });
                tokio::time::timeout(
                    parameters.timeout,
                    endpoint_pin.connect_with_connector(connector),
                )
                .await
                .map_err(|_| TestkitError::TimeoutExceeded {
                    operation: "connexion TLS".into(),
                })?
                .map_err(|e| TestkitError::Tls {
                    reason: format!("certificat serveur refusé : {e}"),
                })?
            }
        };
        let client = proto::g_nmi_client::GNmiClient::new(channel)
            .max_decoding_message_size(parameters.message_max);
        Ok(GnmiControlClient {
            parameters,
            client: tokio::sync::Mutex::new(client),
            flow: Arc::new(std::sync::Mutex::new(Vec::new())),
            senders: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
    }

    /// `Capabilities`.
    pub async fn capabilities(&self) -> Result<ControlCapabilities, TestkitError> {
        let mut c = self.client.lock().await;
        let response = c
            .capabilities(self.request(proto::CapabilityRequest::default())?)
            .await
            .map_err(|s| status_error_for(s, "capabilities"))?
            .into_inner();
        Ok(ControlCapabilities {
            version_gnmi: response.g_nmi_version,
            encodings: response
                .supported_encodings
                .into_iter()
                .filter_map(|e| match e {
                    0 => Some(ControlEncoding::Json),
                    1 => Some(ControlEncoding::Bytes),
                    2 => Some(ControlEncoding::Proto),
                    3 => Some(ControlEncoding::Ascii),
                    4 => Some(ControlEncoding::JsonIetf),
                    _ => None,
                })
                .collect(),
            models: response
                .supported_models
                .into_iter()
                .map(|m| ModelControl {
                    name: m.name,
                    organization: m.organization,
                    version: m.version,
                })
                .collect(),
        })
    }

    /// `Get`.
    pub async fn read(&self, request: &GetRequest) -> Result<GetControlResponse, TestkitError> {
        let req = proto::GetRequest {
            prefix: request.path_prefix.as_ref().map(prefix_to_proto),
            path: request.paths.iter().map(path_to_proto).collect(),
            r#type: match request.data_type {
                ControlDataType::All => 0,
                ControlDataType::Config => 1,
                ControlDataType::State => 2,
                ControlDataType::Operational => 3,
            },
            encoding: encoding_code(request.encoding),
        };
        let mut c = self.client.lock().await;
        let r = c
            .get(self.request(req)?)
            .await
            .map_err(|s| status_error_for(s, "get"))?
            .into_inner();
        let notifications = r
            .notification
            .into_iter()
            .map(notification_from_proto)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(GetControlResponse { notifications })
    }

    /// `Set`: **one** `SetRequest` for the whole request.
    pub async fn write(&self, request: &SetRequest) -> Result<SetControlResponse, TestkitError> {
        let mut raw = proto::SetRequest {
            prefix: request.path_prefix.as_ref().map(prefix_to_proto),
            ..Default::default()
        };
        for p in &request.deletions {
            raw.delete.push(path_to_proto(p));
        }
        for u in &request.replacements {
            raw.replace.push(update_to_proto(u)?);
        }
        for u in &request.updates {
            raw.update.push(update_to_proto(u)?);
        }
        let mut c = self.client.lock().await;
        let r = c
            .set(self.request(raw)?)
            .await
            .map_err(|s| status_error_for(s, "set"))?
            .into_inner();
        Ok(SetControlResponse {
            path_prefix: r.prefix.map(prefix_from_proto).transpose()?,
            timestamp_ns: r.timestamp,
            results: r
                .response
                .into_iter()
                .filter_map(|x| {
                    Some(ControlOperationResult {
                        path: path_from_proto(x.path?).ok()?,
                        operation: match x.op {
                            1 => SetControlOperation::Delete,
                            2 => SetControlOperation::Replace,
                            3 => SetControlOperation::Update,
                            _ => return None,
                        },
                        code: 0,
                        message: String::new(),
                    })
                })
                .collect(),
        })
    }

    /// Opens a `Subscribe` stream and sends the `SubscriptionList`. The stream
    /// first returns the notifications of the current state,
    /// then `SyncTerminated` (unless `changes_only`, which only sends `SyncTerminated`).
    pub async fn subscribe_to(
        &self,
        request: &SubscribeRequest,
    ) -> Result<SubscriptionFlow, TestkitError> {
        let list = proto::SubscriptionList {
            prefix: request.path_prefix.as_ref().map(prefix_to_proto),
            subscription: request
                .subscriptions
                .iter()
                .map(|a| proto::Subscription {
                    path: Some(path_to_proto(&a.path)),
                    sample_interval: a.interval_ns,
                    suppress_redundant: a.delete_redundant,
                    heartbeat_interval: a.heartbeat_ns,
                    mode: match a.mode {
                        FlowMode::ChosenByTarget => 0,
                        FlowMode::OnChange => 1,
                        FlowMode::Sample => 2,
                    },
                })
                .collect(),
            mode: match request.mode {
                SubscriptionMode::Stream => 0,
                SubscriptionMode::Once => 1,
                SubscriptionMode::Poll => 2,
            },
            updates_only: request.changes_only,
            encoding: 4,
        };
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tx.send(proto::SubscribeRequest {
            request: Some(proto::subscribe_request::Request::Subscribe(list)),
        })
        .await
        .map_err(|_| TestkitError::Transport {
            reason: "flux Subscribe fermé".into(),
        })?;
        let mut client = self.client.lock().await;
        let response = client
            .subscribe(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
            .map_err(status_error)?
            .into_inner();
        let (tx_reponse, rx_reponse) = tokio::sync::mpsc::channel(16);
        let task = tokio::spawn(async move {
            let mut flow = response;
            loop {
                match flow.message().await {
                    Ok(Some(message)) => {
                        if tx_reponse.send(Ok(message)).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(status) => {
                        let _ = tx_reponse.send(Err(status)).await;
                        return;
                    }
                }
            }
        });
        let stopping = Arc::new(task.abort_handle());
        if let Ok(mut flows_open) = self.flow.lock() {
            flows_open.retain(|weak| weak.strong_count() > 0);
            flows_open.push(Arc::downgrade(&stopping));
        }
        let sender = Arc::new(tokio::sync::Mutex::new(Some(tx)));
        if let Ok(mut senders) = self.senders.lock() {
            senders.retain(|weak| weak.strong_count() > 0);
            senders.push(Arc::downgrade(&sender));
        }
        Ok(SubscriptionFlow {
            mode: request.mode,
            sender,
            receiver: rx_reponse,
            stopping,
        })
    }

    /// Sends **raw** bytes as a message of a unary RPC (`Capabilities`, `Get`, `Set`) and returns the raw bytes of the
    /// response. To exercise a target with a corrupt protobuf or an oversized message (`BRIEF-TEST-7`). `Subscribe` is not
    /// allowed here (use `subscribe_to`).
    pub async fn call_bytes(
        &self,
        rpc: RpcGnmi,
        bytes: &[u8],
    ) -> Result<Vec<u8>, TestkitError> {
        let mut c = self.client.lock().await;
        match rpc {
            RpcGnmi::Capabilities => {
                let r = proto::CapabilityRequest::decode(bytes)
                    .map_err(|_| status_local_argument("Capabilities protobuf invalide"))?;
                Ok(c.capabilities(self.raw_request(r, bytes)?)
                    .await
                    .map_err(status_error)?
                    .into_inner()
                    .encode_to_vec())
            }
            RpcGnmi::Get => {
                let r = proto::GetRequest::decode(bytes)
                    .map_err(|_| status_local_argument("Get protobuf invalide"))?;
                Ok(c.get(self.raw_request(r, bytes)?)
                    .await
                    .map_err(status_error)?
                    .into_inner()
                    .encode_to_vec())
            }
            RpcGnmi::Set => {
                let r = proto::SetRequest::decode(bytes)
                    .map_err(|_| status_local_argument("Set protobuf invalide"))?;
                Ok(c.set(self.raw_request(r, bytes)?)
                    .await
                    .map_err(status_error)?
                    .into_inner()
                    .encode_to_vec())
            }
            RpcGnmi::Subscribe => Err(configuration_error("utiliser souscrire pour Subscribe")),
        }
    }

    /// Closes the channel.
    pub async fn close(self) {
        let senders = self
            .senders
            .lock()
            .ok()
            .map(|list| {
                list
                    .iter()
                    .filter_map(std::sync::Weak::upgrade)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for sender in senders {
            sender.lock().await.take();
        }
        if let Ok(flow) = self.flow.lock() {
            for stopping in flow.iter().filter_map(std::sync::Weak::upgrade) {
                stopping.abort();
            }
        }
    }
}

impl Drop for GnmiControlClient {
    fn drop(&mut self) {
        if let Ok(senders) = self.senders.lock() {
            for sender in senders.iter().filter_map(std::sync::Weak::upgrade) {
                if let Ok(mut sender) = sender.try_lock() {
                    sender.take();
                }
            }
        }
        if let Ok(flow) = self.flow.lock() {
            for stopping in flow.iter().filter_map(std::sync::Weak::upgrade) {
                stopping.abort();
            }
        }
    }
}

fn encoding_code(e: ControlEncoding) -> i32 {
    match e {
        ControlEncoding::Json => 0,
        ControlEncoding::Bytes => 1,
        ControlEncoding::Proto => 2,
        ControlEncoding::Ascii => 3,
        ControlEncoding::JsonIetf => 4,
    }
}
fn status_error(s: Status) -> TestkitError {
    status_error_for(s, "gNMI")
}

fn status_error_for(s: Status, operation: &str) -> TestkitError {
    if s.code() == tonic::Code::DeadlineExceeded
        || (s.code() == tonic::Code::Cancelled
            && s.message().to_ascii_lowercase().contains("timeout"))
    {
        return TestkitError::TimeoutExceeded {
            operation: operation.to_owned(),
        };
    }
    let set_results = DetailsSetProto::decode(s.details())
        .ok()
        .map(|d| {
            d.operations
                .into_iter()
                .filter_map(|x| {
                    Some(ControlOperationResult {
                        path: path_from_proto(x.path?).ok()?,
                        operation: match x.operation {
                            1 => SetControlOperation::Delete,
                            2 => SetControlOperation::Replace,
                            3 => SetControlOperation::Update,
                            _ => return None,
                        },
                        code: x.code,
                        message: x.message.chars().take(512).collect(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    TestkitError::Status {
        code: s.code() as i32,
        message: s.message().chars().take(512).collect(),
        set_results,
    }
}

#[derive(Debug)]
struct FingerprintVerifier {
    fingerprint: Vec<u8>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        cert: &rustls::pki_types::CertificateDer<'_>,
        _intermediate: &[rustls::pki_types::CertificateDer<'_>],
        _name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        if Sha256::digest(cert.as_ref()).as_slice() != self.fingerprint.as_slice() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        let (start, end) = cert_validity(cert.as_ref()).ok_or(
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        let instant = now.as_secs() as i64;
        if instant < start {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if instant > end {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(msg, cert, signature, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(msg, cert, signature, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn fingerprint_expected(hex: &str) -> Result<Vec<u8>, TestkitError> {
    if hex.len() != 64 {
        return Err(TestkitError::Tls {
            reason: "empreinte SHA-256 invalide".into(),
        });
    }
    let bytes = hex_decode(hex, 32)
        .filter(|v| v.len() == 32)
        .ok_or_else(|| TestkitError::Tls {
            reason: "empreinte SHA-256 invalide".into(),
        })?;
    Ok(bytes)
}

fn der_element(input: &[u8], position: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *input.get(position)?;
    let first = *input.get(position.checked_add(1)?)?;
    let (length, start) = if first & 0x80 == 0 {
        (usize::from(first), position + 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let end = position.checked_add(2)?.checked_add(count)?;
        let mut n = 0usize;
        for b in input.get(position + 2..end)? {
            n = n.checked_mul(256)?.checked_add(usize::from(*b))?;
        }
        (n, end)
    };
    let end = start.checked_add(length)?;
    Some((tag, input.get(start..end)?, end))
}

fn asn1_instant(tag: u8, value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    let (year, offset) = if tag == 0x17 {
        let yy = text.get(..2)?.parse::<i64>().ok()?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
    } else if tag == 0x18 {
        (text.get(..4)?.parse::<i64>().ok()?, 4)
    } else {
        return None;
    };
    let number = |start: usize, len: usize| text.get(start..start + len)?.parse::<i64>().ok();
    let month = number(offset, 2)?;
    let day = number(offset + 2, 2)?;
    let hour = number(offset + 4, 2)?;
    let minute = number(offset + 6, 2)?;
    let second = number(offset + 8, 2)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468) * 86400 + hour * 3600 + minute * 60 + second)
}

fn cert_validity(cert: &[u8]) -> Option<(i64, i64)> {
    let (tag, outer, _) = der_element(cert, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = der_element(outer, 0)?;
    if tag != 0x30 {
        return None;
    }
    let mut p = 0;
    if der_element(tbs, p)?.0 == 0xa0 {
        p = der_element(tbs, p)?.2;
    }
    for _ in 0..3 {
        p = der_element(tbs, p)?.2;
    }
    let (tag, validity, _) = der_element(tbs, p)?;
    if tag != 0x30 {
        return None;
    }
    let (before_tag, before, next) = der_element(validity, 0)?;
    let (after_tag, after, _) = der_element(validity, next)?;
    Some((
        asn1_instant(before_tag, before)?,
        asn1_instant(after_tag, after)?,
    ))
}
fn notification_from_proto(
    n: proto::Notification,
) -> Result<ControlNotification, TestkitError> {
    let path_prefix = n.prefix.map(prefix_from_proto).transpose()?;
    let updates = n
        .update
        .into_iter()
        .map(update_from_proto)
        .collect::<Result<Vec<_>, _>>()?;
    let deletions = n
        .delete
        .into_iter()
        .map(path_from_proto)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ControlNotification {
        timestamp_ns: n.timestamp,
        path_prefix,
        updates,
        deletions,
    })
}

/// `Subscribe` stream opened by [`GnmiControlClient::subscribe_to`].
pub struct SubscriptionFlow {
    mode: SubscriptionMode,
    sender: Arc<SendSubscribeSlot>,
    receiver: tokio::sync::mpsc::Receiver<Result<proto::SubscribeResponse, Status>>,
    stopping: Arc<tokio::task::AbortHandle>,
}

impl fmt::Debug for SubscriptionFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluxSouscription")
            .field("mode", &self.mode)
            .finish()
    }
}

impl SubscriptionFlow {
    /// Mode of this stream's subscription list.
    pub fn mode(&self) -> SubscriptionMode {
        self.mode
    }

    /// Waits for the next event, at most `timeout`. `Ok(None)`: the server closed the
    /// stream with status `OK` (end of a `ONCE`). A server error status: [`TestkitError::Status`].
    /// No event within the timeout: [`TestkitError::TimeoutExceeded`] (the stream stays open).
    pub async fn next(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<SubscribeEvent>, TestkitError> {
        let next = tokio::time::timeout(timeout, self.receiver.recv())
            .await
            .map_err(|_| TestkitError::TimeoutExceeded {
                operation: "subscribe".into(),
            })?;
        let Some(next) = next else { return Ok(None) };
        let msg = next.map_err(status_error)?;
        match msg.response {
            Some(proto::subscribe_response::Response::SyncResponse(_)) => {
                Ok(Some(SubscribeEvent::SyncTerminated))
            }
            Some(proto::subscribe_response::Response::Update(n)) => Ok(Some(
                SubscribeEvent::Notification(notification_from_proto(n)?),
            )),
            Some(proto::subscribe_response::Response::Error(e)) => Err(TestkitError::Status {
                code: e.code as i32,
                message: e.message.chars().take(512).collect(),
                set_results: vec![],
            }),
            None => Err(protocol_error("SubscribeResponse vide")),
        }
    }

    /// `POLL`: sends a `Poll` message; the response (notifications, then `SyncTerminated`) is read with `next`. On a stream
    /// that is not `POLL`, the device answers `INVALID_ARGUMENT`.
    pub async fn query(&mut self) -> Result<(), TestkitError> {
        if self.mode != SubscriptionMode::Poll {
            return Err(TestkitError::Status {
                code: 3,
                message: "Poll interdit hors du mode POLL".into(),
                set_results: vec![],
            });
        }
        let sender = self.sender.lock().await;
        sender
            .as_ref()
            .ok_or_else(|| protocol_error("flux fermé"))?
            .send(proto::SubscribeRequest {
                request: Some(proto::subscribe_request::Request::Poll(proto::Poll {})),
            })
            .await
            .map_err(|_| TestkitError::Transport {
                reason: "flux Subscribe fermé".into(),
            })
    }

    /// Cancels the RPC (the client ends the subscription: `gNMI-spec-3.5.1.1-MUST-2`).
    pub async fn close(self) {
        self.stopping.abort();
    }
}

impl Drop for SubscriptionFlow {
    fn drop(&mut self) {
        self.stopping.abort();
        if let Ok(mut sender) = self.sender.try_lock() {
            sender.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn flow_accepted_activate_tcp_nodelay() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("écouteur local");
        let client = tokio::net::TcpStream::connect(listener.local_addr().expect("adresse"));
        let (_, server) = tokio::join!(client, listener.accept());
        let (socket, _) = server.expect("connexion acceptée");
        activate_nodelay(&socket).expect("TCP_NODELAY doit être activable");
        assert!(socket.nodelay().expect("lecture de TCP_NODELAY"));
    }

    fn field_bytes(field: u8, value: &[u8]) -> Vec<u8> {
        let mut outcome = vec![(field << 3) | 2, value.len() as u8];
        outcome.extend_from_slice(value);
        outcome
    }

    fn list_subscribe_factory(mode: u8) -> Vec<u8> {
        let subscription = field_bytes(1, &[]); // root path, serialized as an empty sub-message
        let mut list = field_bytes(2, &subscription);
        list.extend([0x28, mode]); // field 5: SubscriptionList.mode (ONCE=1, POLL=2)
        field_bytes(1, &list)
    }

    #[tokio::test]
    async fn subscribe_reads_official_field_numbers_from_raw_bytes() {
        for (mode, attend_sync_initiale) in [(1_u8, true), (2_u8, false)] {
            let fixture =
                FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS valide");
            let mut config =
                ConfigGnmiSimulator::new_value("subscribe-wire", fixture.identity_server());
            config.data_initial.insert(
                String::new(),
                serde_json::json!({"system":{"config":{"hostname":"routeur"}}}),
            );
            let simulator = GnmiSimulator::start(config)
                .await
                .expect("serveur démarré");
            let client = GnmiControlClient::connect(GnmiControlParameters::new(
                simulator.address(),
                "localhost",
                TlsControlVerification::Authority(fixture.pem_authority.clone()),
            ))
            .await
            .expect("client connecté");

            // These bytes follow the OpenConfig tags written here, independently of the generated .proto.
            let raw = list_subscribe_factory(mode);
            let list = match proto::SubscribeRequest::decode(raw.as_slice())
                .expect("octets protobuf valides")
                .request
            {
                Some(proto::subscribe_request::Request::Subscribe(list)) => list,
                _ => panic!("les octets bruts doivent porter une SubscriptionList"),
            };
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tx.send(proto::SubscribeRequest {
                request: Some(proto::subscribe_request::Request::Subscribe(list)),
            })
            .await
            .expect("requête envoyée");
            let mut rpc = client.client.lock().await;
            let mut stream = rpc
                .subscribe(tokio_stream::wrappers::ReceiverStream::new(rx))
                .await
                .expect("Subscribe accepté")
                .into_inner();
            if attend_sync_initiale {
                assert!(matches!(
                    stream
                        .message()
                        .await
                        .expect("notification reçue")
                        .and_then(|r| r.response),
                    Some(proto::subscribe_response::Response::Update(_))
                ));
                assert!(matches!(
                    stream
                        .message()
                        .await
                        .expect("sync reçu")
                        .and_then(|r| r.response),
                    Some(proto::subscribe_response::Response::SyncResponse(true))
                ));
                assert!(stream.message().await.expect("fin ONCE reçue").is_none());
            } else {
                assert!(
                    tokio::time::timeout(Duration::from_millis(40), stream.message())
                        .await
                        .is_err(),
                    "POLL ne doit rien émettre avant Poll"
                );
                tx.send(proto::SubscribeRequest {
                    request: Some(proto::subscribe_request::Request::Poll(proto::Poll {})),
                })
                .await
                .expect("Poll envoyé");
                let poll_update = stream.message().await.expect("notification POLL reçue");
                assert!(
                    matches!(
                        poll_update.as_ref().and_then(|r| r.response.as_ref()),
                        Some(proto::subscribe_response::Response::Update(_))
                    ),
                    "réponse POLL inattendue: {poll_update:?}"
                );
                assert!(matches!(
                    stream
                        .message()
                        .await
                        .expect("sync POLL reçu")
                        .and_then(|r| r.response),
                    Some(proto::subscribe_response::Response::SyncResponse(true))
                ));
            }
            drop(rpc);
            client.close().await;
            simulator.stop().await;
        }
    }

    #[tokio::test]
    async fn gnmi_path_too_long_is_rejected_quickly() {
        let fixture =
            FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS valide");
        let config = ConfigGnmiSimulator::new_value("chemin-hostile", fixture.identity_server());
        let simulator = GnmiSimulator::start(config)
            .await
            .expect("serveur démarré");
        let client = GnmiControlClient::connect(GnmiControlParameters::new(
            simulator.address(),
            "localhost",
            TlsControlVerification::Authority(fixture.pem_authority.clone()),
        ))
        .await
        .expect("client connecté");
        let request = proto::GetRequest {
            path: vec![proto::Path {
                elem: (0..1_025)
                    .map(|_| proto::PathElem {
                        name: "x".into(),
                        key: Default::default(),
                    })
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let start = Instant::now();
        let outcome = tokio::time::timeout(Duration::from_millis(500), async {
            client.client.lock().await.get(Request::new(request)).await
        })
        .await
        .expect("rejet borné");
        assert_eq!(
            outcome.expect_err("chemin hostile refusé").code(),
            tonic::Code::InvalidArgument
        );
        assert!(start.elapsed() < Duration::from_millis(500));
        client.close().await;
        simulator.stop().await;
    }

    #[tokio::test]
    async fn subscribe_refuses_poll_and_second_list_on_open_flow() {
        for envoie_poll in [true, false] {
            let fixture =
                FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS valide");
            let mut config =
                ConfigGnmiSimulator::new_value("subscribe-invalid", fixture.identity_server());
            config
                .data_initial
                .insert(String::new(), serde_json::json!({"leaf":"v"}));
            let simulator = GnmiSimulator::start(config)
                .await
                .expect("serveur démarré");
            let client = GnmiControlClient::connect(GnmiControlParameters::new(
                simulator.address(),
                "localhost",
                TlsControlVerification::Authority(fixture.pem_authority.clone()),
            ))
            .await
            .expect("client connecté");
            let raw = list_subscribe_factory(0);
            let list = match proto::SubscribeRequest::decode(raw.as_slice())
                .expect("octets fabriqués")
                .request
            {
                Some(proto::subscribe_request::Request::Subscribe(list)) => list,
                _ => panic!("SubscriptionList attendue"),
            };
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tx.send(proto::SubscribeRequest {
                request: Some(proto::subscribe_request::Request::Subscribe(list.clone())),
            })
            .await
            .expect("première liste envoyée");
            let mut rpc = client.client.lock().await;
            let mut stream = rpc
                .subscribe(tokio_stream::wrappers::ReceiverStream::new(rx))
                .await
                .expect("flux ouvert")
                .into_inner();
            assert!(stream.message().await.expect("état initial").is_some());
            assert!(stream.message().await.expect("synchro initiale").is_some());
            let invalid = if envoie_poll {
                proto::SubscribeRequest {
                    request: Some(proto::subscribe_request::Request::Poll(proto::Poll {})),
                }
            } else {
                proto::SubscribeRequest {
                    request: Some(proto::subscribe_request::Request::Subscribe(list)),
                }
            };
            tx.send(invalid)
                .await
                .expect("message invalide transmis au serveur");
            let error = tokio::time::timeout(Duration::from_millis(500), stream.message())
                .await
                .expect("rejet rapide")
                .expect_err("serveur doit refuser le message");
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            drop(rpc);
            client.close().await;
            simulator.stop().await;
        }
    }

    #[tokio::test]
    async fn server_decodes_message_greater_than_default_tonic() {
        let fixture =
            FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS valide");
        let config = ConfigGnmiSimulator::new_value("message-16-mio", fixture.identity_server());
        let simulator = GnmiSimulator::start(config)
            .await
            .expect("serveur démarré");
        let client = GnmiControlClient::connect(GnmiControlParameters::new(
            simulator.address(),
            "localhost",
            TlsControlVerification::Authority(fixture.pem_authority.clone()),
        ))
        .await
        .expect("client connecté");
        let payload = "x".repeat(5 * 1024 * 1024);
        let request = SetRequest {
            updates: vec![UpdateControl {
                path: ControlPath::parse("/system/config/hostname").expect("chemin valide"),
                value: ControlValue::Text(payload),
            }],
            ..Default::default()
        };
        let outcome = tokio::time::timeout(Duration::from_secs(5), client.write(&request))
            .await
            .expect("message 5 Mio traité sans dépasser le délai");
        assert!(
            outcome.is_ok(),
            "message inférieur à message_max refusé: {outcome:?}"
        );
        client.close().await;
        simulator.stop().await;
    }

    #[tokio::test]
    async fn set_rejected_before_transaction_is_logged_as_status() {
        let fixture =
            FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS valide");
        let mut config = ConfigGnmiSimulator::new_value("set-refuse", fixture.identity_server());
        config.limits.max_paths = 1;
        let simulator = GnmiSimulator::start(config)
            .await
            .expect("serveur démarré");
        let client = GnmiControlClient::connect(GnmiControlParameters::new(
            simulator.address(),
            "localhost",
            TlsControlVerification::Authority(fixture.pem_authority.clone()),
        ))
        .await
        .expect("client connecté");
        let request = SetRequest {
            updates: ["/system/config/hostname", "/system/config/domain-name"]
                .into_iter()
                .map(|path| UpdateControl {
                    path: ControlPath::parse(path).expect("chemin valide"),
                    value: ControlValue::Text("v".into()),
                })
                .collect(),
            ..Default::default()
        };
        let outcome = client.write(&request).await;
        assert!(matches!(
            outcome,
            Err(TestkitError::Status { code: 3, .. })
        ));
        assert!(matches!(
            simulator.log_requests().last().map(|r| &r.decision),
            Some(SimulatedDecision::Status {
                code: 3,
                applied_one: false
            })
        ));
        client.close().await;
        simulator.stop().await;
    }

    #[test]
    fn path_with_escaped_key_round_trips() {
        let path = ControlPath::parse("/a[k=x\\]y\\/z\\\\w]")
            .expect("le chemin d'essai doit être valide");
        assert_eq!(
            ControlPath::parse(&path.to_string()).ok(),
            Some(path)
        );
    }

    #[test]
    fn path_rejects_escape_outside_key() {
        assert!(matches!(
            ControlPath::parse("/a\\"),
            Err(TestkitError::Protocol { .. })
        ));
    }

    #[test]
    fn prefix_normalized_native_origin() {
        let path_prefix = ControlPrefix {
            origin: Some("openconfig".into()),
            ..ControlPrefix::default()
        };
        let path = ControlPath {
            origin: Some("native".into()),
            ..ControlPath::default()
        };
        assert_eq!(
            path_prefix.concatenate(&path).origin.as_deref(),
            Some("openconfig")
        );
    }

    #[test]
    fn set_encode_decode_preserves_value() {
        let path = ControlPath::parse("/system/config/name").expect("chemin valide");
        let request = SetRequest {
            updates: vec![UpdateControl {
                path,
                value: ControlValue::json_ietf(&serde_json::json!("edge")),
            }],
            ..SetRequest::default()
        };
        let bytes = encode_set_request(&request).expect("encodage protobuf valide");
        assert_eq!(decode_set_request(&bytes).ok(), Some(request));
    }

    #[test]
    fn secret_absent_from_debug() {
        let secret = SecretGnmi::new("valeur-confidentielle-test");
        assert!(!format!("{secret:?}").contains("valeur-confidentielle-test"));
    }

    #[tokio::test]
    async fn measure_set_at_maximum_path_count() {
        let fixture = FixtureTls::generate(&OptionsFixtureTls::by_default())
            .expect("la fixture TLS de mesure doit être valide");
        let config = ConfigGnmiSimulator::new_value("mesure-wp511", fixture.identity_server());
        let count = config.limits.max_paths;
        let simulator = GnmiSimulator::start(config.clone())
            .await
            .expect("le simulateur de mesure doit démarrer");
        let parameters = GnmiControlParameters::new(
            simulator.address(),
            "localhost",
            TlsControlVerification::Authority(fixture.pem_authority.clone()),
        );
        let client = GnmiControlClient::connect(parameters)
            .await
            .expect("le client de mesure doit se connecter");
        let path = ControlPath::parse("/system/config/hostname")
            .expect("le chemin de mesure doit être valide");
        let request = SetRequest {
            updates: (0..count)
                .map(|_| UpdateControl {
                    path: path.clone(),
                    value: ControlValue::Text("routeur-mesure".into()),
                })
                .collect(),
            ..SetRequest::default()
        };
        let start = Instant::now();
        let response = client
            .write(&request)
            .await
            .expect("Set à la limite de chemins doit réussir");
        let duration = start.elapsed();
        eprintln!(
            "MESURE_RELEASE_SET_1024_MS={:.3}",
            duration.as_secs_f64() * 1000.0
        );
        assert_eq!(response.results.len(), count);
        assert_eq!(simulator.counter_requests(RpcGnmi::Set), 1);
        client.close().await;
        simulator.stop().await;
    }

    fn element(name: &str, keys: &[(&str, &str)]) -> ControlItem {
        ControlItem {
            name: name.into(),
            keys: keys
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn json_update_created_absent_list_with_two_keys() {
        let mut root = serde_json::json!({"protocols": {}});
        let path = [
            element("protocols", &[]),
            element("protocol", &[("identifier", "BGP"), ("name", "BGP")]),
        ];
        let value = serde_json::json!({"identifier": "BGP", "name": "BGP", "bgp": {"global": {}}});
        assert!(json_update(
            &mut root,
            &path,
            Some(value.clone()),
            false
        ));
        assert_eq!(root["protocols"]["protocol"], serde_json::json!([value]));
        // A deletion on an absent list creates nothing.
        let mut empty = serde_json::json!({});
        assert!(json_update(&mut empty, &path, None, false));
        assert_eq!(empty, serde_json::json!({}));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn json_update_found_numeric_key() {
        let mut root =
            serde_json::json!({"vlans": {"vlan": [{"vlan-id": 100, "config": {"name": "a"}}]}});
        let path = [
            element("vlans", &[]),
            element("vlan", &[("vlan-id", "100")]),
            element("config", &[]),
        ];
        assert!(json_update(
            &mut root,
            &path,
            Some(serde_json::json!({"name": "b"})),
            false
        ));
        let list = root["vlans"]["vlan"].as_array().map(Vec::len);
        assert_eq!(
            list,
            Some(1),
            "l'élément existant est mis à jour, pas dupliqué"
        );
        assert_eq!(root["vlans"]["vlan"][0]["config"]["name"], "b");
        assert_eq!(key_text(&serde_json::json!(100)).as_deref(), Some("100"));
        assert_eq!(key_text(&serde_json::json!(true)).as_deref(), Some("true"));
        assert_eq!(key_text(&serde_json::json!({"a": 1})), None);
    }
}
