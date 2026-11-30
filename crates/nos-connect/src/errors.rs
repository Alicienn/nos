//! Typed errors of `nos-connect` (final for J1).
//!
//! All the fallible functions of module M6 return a [`ConnectionError`]. Messages
//! are in French, name the device when it is known, and **never** contain a
//! secret (password, passphrase): secrets go through the masked type
//! [`crate::netconf_transport::Secret`].
//!
//! A NETCONF `<rpc-error>` (RFC 6241 §4.3) is kept field
//! by field in [`RpcError`]; a reply that contains at
//! least one of severity `error` becomes [`ConnectionError::Rpc`].
//!
//! The errors returned by the methods of `ClientNetconf` (`netconf_client`) **and by the
//! connection** (`TransportNetconf::connect_ssh`, operation `connection`) are wrapped in
//! [`ConnectionError::Operation`], which adds the device name and the operation. Profile, cache,
//! secret and frame-decoder errors (without a device) are not.
//! The code that wants to test the nature of the error uses [`ConnectionError::cause`], which returns
//! the « underlying » variant whether or not the error is wrapped.
//!
//! # Additions of J5 (WP501)
//!
//! The methods of `ClientGnmi` follow the same rule as `ClientNetconf`: every error is
//! wrapped in [`ConnectionError::Operation`] (`operation`: `connection`, `capabilities`, `get`
//! or `set`); the nature is tested with [`ConnectionError::cause`]. The pure functions (path
//! parsing, conversions, message decoding) return the error **without** a wrapper. The gNMI
//! errors of the device are [`ConnectionError::GnmiStatus`] (gRPC code kept as is).
//!
//! ```
//! use nos_connect::errors::ConnectionError;
//!
//! let e = ConnectionError::Operation {
//!     device: "pe1".to_owned(),
//!     operation: "get-config".to_owned(),
//!     source: Box::new(ConnectionError::ClosedSession),
//! };
//! assert!(matches!(e.cause(), ConnectionError::ClosedSession));
//! assert!(e.to_string().contains("pe1"));
//! assert!(e.to_string().contains("get-config"));
//! ```

use std::path::PathBuf;
use std::time::Duration;

use nos_data::errors::DataError;
use nos_yang::errors::YangError;
use thiserror::Error;

fn expected_suffix(expected_value: &Option<String>) -> String {
    match expected_value {
        Some(a) => format!(" (expected: {a})"),
        None => " (no fingerprint expected for this host)".to_owned(),
    }
}

fn line_suffix(line: &Option<u32>) -> String {
    match line {
        Some(n) => format!(" line {n}"),
        None => String::new(),
    }
}

fn field_suffix(field: &Option<String>) -> String {
    match field {
        Some(c) => format!(" field '{c}'"),
        None => String::new(),
    }
}

fn details_suffix(details: &str) -> String {
    if details.is_empty() {
        String::new()
    } else {
        format!(" ({details})")
    }
}

fn errors_suffix(errors: &[RpcError]) -> String {
    if errors.is_empty() {
        String::new()
    } else {
        format!(" ; the device also returned: {}", rpc_error_summary(errors))
    }
}

fn rpc_error_summary(errors: &[RpcError]) -> String {
    match errors.first() {
        Some(first_one) if errors.len() == 1 => first_one.to_string(),
        Some(first_one) => format!("{} (and {} other(s))", first_one, errors.len() - 1),
        None => "no details".to_owned(),
    }
}

/// Connection, transport, NETCONF protocol or profile error.
///
/// The enumeration is deliberately not `#[non_exhaustive]`: any variant added later is a
/// contract change reviewed by a human. It derives `Debug, Clone, PartialEq, Eq`
/// (`YangError` and `DataError` do too); to test the nature of a wrapped error,
/// use [`ConnectionError::cause`].
///
/// ```
/// use nos_connect::errors::ConnectionError;
///
/// let e = ConnectionError::MessageTooBig { limit: 1_048_576 };
/// assert!(e.to_string().contains("1048576"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectionError {
    /// TCP connection impossible or cut (host unreachable, port closed, connection reset).
    #[error("cannot connect to {host}: {message}")]
    Network {
        /// Address and port (`host:port`).
        host: String,
        /// Cause, without secret.
        message: String,
    },

    /// SSH protocol failure other than a key or password refusal (incompatible
    /// algorithms, `netconf` subsystem refused, channel closed...).
    #[error("SSH error with {host}: {message}")]
    Ssh {
        /// Address and port (`host:port`).
        host: String,
        /// Cause, without secret.
        message: String,
    },

    /// The presented host key is not the one expected (or is not known). The
    /// connection is cut **before** any authentication (RFC 6242 §6).
    #[error(
        "host key refused for {host}: received {fingerprint_received}{}",
        expected_suffix(.fingerprint_expected)
    )]
    HostKeyRefused {
        /// Address and port (`host:port`).
        host: String,
        /// SHA-256 fingerprint of the key received, OpenSSH format (`SHA256:<base64 without =>`).
        fingerprint_received: String,
        /// Expected fingerprint: `Some` for `HostVerification::Fingerprint` and for a host known from the
        /// file with another key; `None` when the host is absent from the known-hosts
        /// file (« unknown host key »).
        fingerprint_expected: Option<String>,
    },

    /// The device refused the authentication.
    #[error("authentication refused by {host} for user {user}")]
    AuthenticationDenied {
        /// Address and port (`host:port`).
        host: String,
        /// Username presented (never the secret).
        user: String,
    },

    /// An operation did not complete within the configured timeout (`TransportTimeouts`). `operation` is
    /// **always the name of the NETCONF operation** in progress (`connection`, `hello`, `get-config`,
    /// `edit-config`...), never « send » or « receive ».
    #[error("timeout exceeded for {operation} after {duration:?}")]
    TimeoutExceeded {
        /// Name of the NETCONF operation in progress (`connection`, `hello`, `get-config`...).
        operation: String,
        /// Configured timeout.
        duration: Duration,
    },

    /// Invalid framing (RFC 6242 §4.2): zero chunk size, too long, unexpected
    /// character, stream ended in the middle of a message. The session must be closed.
    #[error("invalid NETCONF frame: {reason}")]
    InvalidFrame {
        /// Precise explanation.
        reason: String,
    },

    /// A message exceeds the configured maximum size (RFC 6242 §4.2: no overflow).
    #[error("NETCONF message too large (limit {limit} bytes)")]
    MessageTooBig {
        /// Configured limit, in bytes.
        limit: usize,
    },

    /// `<hello>` of the server unacceptable (RFC 6241 §8.1): invalid XML, `session-id` absent
    /// or invalid, no `base` capability.
    #[error("<hello> invalid: {reason}")]
    InvalidHello {
        /// Precise explanation.
        reason: String,
    },

    /// The two peers have no base version in common: the session does not continue
    /// (RFC 6241 §8.1).
    #[error("no common NETCONF base version with the device")]
    NoCommonVersion,

    /// Reply that is not well-formed XML, or does not have the expected form.
    #[error("Invalid XML: {reason}")]
    XmlInvalid {
        /// Precise explanation.
        reason: String,
    },

    /// The `message-id` of the reply is not that of the request (RFC 6241 §4.1, §4.2), is
    /// missing, or the reply is not a `<rpc-reply>`. The session is then unusable.
    /// A reply without `message-id` that carries an `<rpc-error>` (case of the server that cannot
    /// read the `message-id`) is also returned this way, and **keeps** the error in `errors`.
    #[error("unexpected response: expected message-id {expected}, received {}{}", .received.as_deref().unwrap_or("none"), errors_suffix(.errors))]
    UnexpectedResponse {
        /// `message-id` of the request.
        expected: String,
        /// `message-id` of the reply, if there is one.
        received: Option<String>,
        /// `<rpc-error>` of the reply (empty if there is none).
        errors: Vec<RpcError>,
    },

    /// The device answered with at least one `<rpc-error>` of severity `error`.
    #[error("{device}: the device returned a NETCONF error: {}", rpc_error_summary(.errors))]
    Rpc {
        /// Device name (the name given to the client).
        device: String,
        /// All the `<rpc-error>` of the reply, in order (warnings included).
        errors: Vec<RpcError>,
    },

    /// The operation requires a capability that the device does not announce; nothing was sent.
    #[error("NETCONF capability missing: {capability}")]
    AbsentCapability {
        /// Short name of the capability (`candidate`, `validate`, `writable-running`,
        /// `rollback-on-error`, `xpath`, `ietf-netconf-monitoring`...).
        capability: String,
    },

    /// Operation refused locally, without sending anything, because the RFC forbids it
    /// (`delete-config` on `running`, `copy-config` with the same source and the same target).
    #[error("operation denied: {reason}")]
    DeniedOperation {
        /// Precise explanation.
        reason: String,
    },

    /// The session is closed or unusable (after `close-session`, a timeout exceeded, an invalid
    /// frame, a desynchronized reply or an operation abandoned midway).
    #[error("NETCONF session closed")]
    ClosedSession,

    /// Device profile unreadable or inconsistent.
    #[error(
        "invalid profile ({path_or_name}{}{}): {reason}",
        line_suffix(.line),
        field_suffix(.field)
    )]
    InvalidProfile {
        /// File path, or profile name when there is no file.
        path_or_name: String,
        /// Line of the YAML file, if known.
        line: Option<u32>,
        /// Faulty field, if known.
        field: Option<String>,
        /// Precise explanation (value received and permitted values when meaningful).
        reason: String,
    },

    /// The profile does not suit this device (for example target `candidate` while
    /// `:candidate` is not announced).
    #[error("profile {profile} incompatible with device: {reason}")]
    IncompatibleProfile {
        /// Profile name.
        profile: String,
        /// Precise explanation.
        reason: String,
    },

    /// No profile in the registry recognizes the `<hello>` of the device.
    #[error("no profile recognizes this device (profiles tried: {})", .tried.join(", "))]
    NoProfileRecognized {
        /// Names of the profiles tried, sorted.
        tried: Vec<String>,
    },

    /// Several profiles recognize the same `<hello>`: we do not choose at random.
    #[error("several profiles match this device: {}", .candidates.join(", "))]
    AmbiguousProfiles {
        /// Names of the matching profiles, sorted.
        candidates: Vec<String>,
    },

    /// The model cache directory is inside a git repository of the project: refused
    /// (publication policy, brief).
    #[error("the model cache must not be inside the repository: {}", .path.display())]
    CacheInRepository {
        /// Refused path.
        path: PathBuf,
    },

    /// Environment variable of a secret absent or
    /// empty. Names the variable, never a value.
    #[error("environment variable missing or empty: {variable}")]
    SecretAbsent {
        /// Name of the variable.
        variable: String,
    },

    /// Error of the M1 contract (reading the YANG library, module text).
    #[error("YANG models: {0}")]
    Schema(#[from] YangError),

    /// Error of the M2 contract (capability `with-defaults`, data).
    #[error("data: {0}")]
    Data(#[from] DataError),

    /// File input-output error (model cache, profile, private key).
    #[error("I/O error on {}: {message}", .path.display())]
    Io {
        /// File or directory concerned.
        path: PathBuf,
        /// Cause, without secret.
        message: String,
    },

    // ----- Additions of J5 (WP501 contract): gNMI, multi-transport profiles, OpenConfig, CLI plugins -----
    /// gRPC error status returned by the device or by the gRPC channel (gNMI, specification 2.5).
    ///
    /// `code` is the canonical gRPC code as is (0 to 16, see [`codes_grpc`]); it is **kept even
    /// if unknown** (a code outside 0 to 16 is not rejected). `message` is the free text of
    /// the device, `details` the context added by the client (number and path of the faulty
    /// operation of a `Set`, `uncertain result` after a cut). Never a secret.
    #[error("gNMI: gRPC status {code} ({}): {message}{}", grpc_code_name(*.code), details_suffix(.details))]
    GnmiStatus {
        /// Canonical gRPC code (`UNAUTHENTICATED` = 16, `NOT_FOUND` = 5, `ABORTED` = 10...).
        code: i32,
        /// Message from the device (or the channel), cleaned and bounded to 512 characters
        /// ([`cap_message`]): a remote device is not trustworthy.
        message: String,
        /// Context added by the client; empty if there is none.
        details: String,
    },

    /// The profile does not declare this function (OpenConfig), or the device does not
    /// offer the requested feature (for example the `JSON_IETF` encoding absent from
    /// `Capabilities`); nothing was sent.
    #[error("profile {profile}: function not supported: {function}")]
    UnsupportedFunction {
        /// Profile name.
        profile: String,
        /// Refused function or feature (`interfaces`, `encoding JSON_IETF`...).
        function: String,
    },

    /// Error returned by a CLI plugin, or panic of a plugin intercepted by the core.
    #[error("plugin CLI {plugin} : {message}")]
    PluginCliError {
        /// Plugin name.
        plugin: String,
        /// Explanation, without secret.
        message: String,
    },

    /// Server TLS certificate refused: unknown authority, SHA-256 fingerprint different
    /// from the pinned one, certificate expired or not yet valid, name not matching. The
    /// connection is cut **before** any authentication.
    #[error("TLS certificate refused: {reason}")]
    InvalidCertificate {
        /// Precise explanation (fingerprint received and expected, end date...), without secret.
        reason: String,
    },

    /// The requested transport is not available for this profile or in this version
    /// (`netconf`, `gnmi` or `cli`).
    #[error("unsupported transport: {transport}")]
    UnsupportedTransport {
        /// Transport name (`netconf`, `gnmi`, `cli`) or value received if unknown.
        transport: String,
    },

    /// gNMI message (protobuf or JSON payload) unreadable, too large or inconsistent.
    /// The local tree is **never** modified by a refused reply.
    #[error("invalid gNMI response: {reason}")]
    InvalidGnmiResponse {
        /// Precise explanation.
        reason: String,
    },

    /// gNMI path that cannot be parsed (text) or converted (wildcard, schema).
    #[error("invalid gNMI path '{path}': {reason}")]
    InvalidGnmiPath {
        /// Faulty path, as received.
        path: String,
        /// Precise explanation.
        reason: String,
    },

    /// A module required by the profile is not announced by the device (`Capabilities`).
    #[error("profile {profile}: required module missing from device: {module}")]
    ModelAbsent {
        /// Profile name.
        profile: String,
        /// Pattern or name of the missing module.
        module: String,
    },

    /// OpenConfig intent outside the permitted limits (VLAN 4096, MTU 100000...).
    /// Nothing is built.
    #[error("invalid intent {function}: field {field}: {reason}")]
    IntentInvalid {
        /// Current function (`interfaces`, `vlan`, `bgp`, `routage-fixed`).
        function: String,
        /// Faulty field.
        field: String,
        /// Precise explanation (value received and permitted range).
        reason: String,
    },

    /// No CLI plugin of this name is registered.
    #[error("unknown CLI plugin: {plugin}")]
    UnknownCliPlugin {
        /// Requested name.
        plugin: String,
    },

    /// A CLI plugin of this name is already registered; the old one stays in place.
    #[error("CLI plugin already registered: {plugin}")]
    DuplicateCliPlugin {
        /// Duplicate name.
        plugin: String,
    },

    /// Reply to a `Set` that cannot be used: number of results different from the number
    /// of operations, inconsistent order, unreadable protobuf. The request **was sent**:
    /// the effect is [`WriteEffect::Uncertain`].
    #[error("unusable gNMI response to a Set: {reason}")]
    InvalidSetResponse {
        /// Precise explanation (for example « 3 results for 5 operations »).
        reason: String,
    },

    /// CLI write that failed **then** was undone by the plugin's rollback: the
    /// configuration is that of before. `cause` is the original failure (often
    /// `CliCommandRefused`). Effect: [`WriteEffect::Unchanged`].
    #[error("CLI plugin {plugin}: write cancelled by rollback: {cause}")]
    CliApplicationCancelled {
        /// Plugin name.
        plugin: String,
        /// Original failure.
        cause: Box<ConnectionError>,
    },

    /// The CLI device refused a command; the following ones were not sent.
    #[error("CLI plugin {plugin}: command {number_value} rejected: {line}: {response}")]
    CliCommandRefused {
        /// Plugin name.
        plugin: String,
        /// Rank of the command in the plan, starting from 1.
        number_value: usize,
        /// Command, **after** `mask_line` (secret values replaced by `***`).
        line: String,
        /// Device reply: cleaned ([`cap_message`]), **masked** by `mask_line`
        /// (a reply may repeat the command) and bounded to 512 characters.
        response: String,
    },

    /// The device is in an unknown state: a failure occurred with no possible rollback
    /// (plugin without `RollbackCapabilities`) or the rollback itself failed. M5 must
    /// re-read the device before any other write.
    #[error("{device}: unknown state, resync needed: {reason}")]
    DeviceDesynchronized {
        /// Device name.
        device: String,
        /// Precise explanation.
        reason: String,
    },

    /// Context added by `ClientNetconf` and by the SSH connection (operation `connection`):
    /// device and operation in progress. `source` is the underlying error (never another
    /// `Operation`).
    #[error("{device}: operation {operation}: {source}")]
    Operation {
        /// Device name (the name given to the client; `host:port` by default).
        device: String,
        /// Name of the NETCONF operation (`get-config`, `edit-config`, `lock`, `hello`...).
        operation: String,
        /// Underlying error.
        source: Box<ConnectionError>,
    },
}

impl ConnectionError {
    /// « Underlying » variant: for [`ConnectionError::Operation`], the wrapped error; otherwise
    /// the error itself. The tests and the callers (M4, M5) use it to test the nature
    /// of an error without caring about the wrapper.
    ///
    /// ```
    /// use nos_connect::errors::ConnectionError;
    ///
    /// let e = ConnectionError::ClosedSession;
    /// assert!(matches!(e.cause(), ConnectionError::ClosedSession));
    /// ```
    pub fn cause(&self) -> &ConnectionError {
        match self {
            ConnectionError::Operation { source, .. } => source.cause(),
            other => other,
        }
    }
}

/// Operation names of [`ConnectionError::TimeoutExceeded`] that change nothing: only those give
/// the effect `Unchanged`; any other name, known or not, gives `Uncertain`.
///
/// ```
/// assert!(nos_connect::errors::OPERATIONS_WITHOUT_WRITE.contains(&"get"));
/// ```
pub const OPERATIONS_WITHOUT_WRITE: [&str; 6] = [
    "connexion",
    "hello",
    "capabilities",
    "get",
    "get-config",
    "get-schema",
];

/// What the configuration in service becomes when a **write** fails or succeeds:
/// M4's decision (`EffectOnDevice::on_failure`) is taken on this type, never on a text.
///
/// ```
/// use nos_connect::errors::{WriteEffect, ConnectionError};
/// let e = ConnectionError::TimeoutExceeded { operation: "set".to_owned(), duration: std::time::Duration::from_secs(5) };
/// assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WriteEffect {
    /// Nothing changed: refusal before sending, or definitive refusal of an atomic transaction.
    Unchanged,
    /// A request that modifies may have left without an usable reply: the device may or
    /// may not have changed. The caller re-reads before any other write.
    Uncertain,
    /// The device confirmed the modification. An **error** never returns `Modified` (M4
    /// deduces it from the failing step, after the effect point); **success results**
    /// return it ([`crate::gnmi::SetResult::effect`]).
    Modified,
}

impl ConnectionError {
    /// Effect on the device of an error returned **by a write** (gNMI `Set`, CLI), table fixed by
    /// the WP501 contract (section 3). Pure, no network; M4 uses it to `EffectOnDevice`.
    ///
    /// | Error (after `cause()`) | Effect |
    /// |---|---|
    /// | `GnmiStatus` with code 3, 5, 6, 7, 9, 10, 11, 12, 16 (definitive refusal of an atomic transaction, `gNMI-spec-3.4.3-MUST-1`) | `Unchanged` |
    /// | `GnmiStatus` with any other code (1, 2, 4, 8, 13, 14, 15, unknown) | `Uncertain` |
    /// | `TimeoutExceeded` whose `operation` is **exactly** `connection`, `hello`, `capabilities`, `get`, `get-config` or `get-schema` (reads and opening) | `Unchanged` |
    /// | `TimeoutExceeded` with **any other** operation (`set`, `cli`, `edit-config`, `commit`, unknown name) | `Uncertain` (cautious default) |
    /// | `InvalidSetResponse`, `DeviceDesynchronized`, `CliCommandRefused` bare | `Uncertain` |
    /// | `CliApplicationCancelled` | `Unchanged` |
    /// | `PluginCliError`, `UnknownCliPlugin` (before any sending) | `Unchanged` |
    /// | `InvalidCertificate`, `Network`, `DeniedOperation`, `UnsupportedFunction`, `InvalidGnmiPath`, `InvalidGnmiResponse`, `ClosedSession` and any other variant | `Unchanged` |
    ///
    /// **Cut after sending**: `Network` and `ClosedSession` only describe a failure **before**
    /// sending (`Unchanged`). After sending a `Set`, the client **never** returns them: a cut,
    /// a timeout or a channel status is returned as `GnmiStatus` (code 14 `UNAVAILABLE`, 2
    /// `UNKNOWN`, 1, 4, 8, 13, 15: all `Uncertain` **by the code**, the `details` field is
    /// only informative) or as `TimeoutExceeded { operation: "set" }`. After sending a CLI line, the
    /// engine converts any cut or timeout into `DeviceDesynchronized`. The `Set` returns
    /// `InvalidGnmiResponse` only **before** sending; after sending, an unreadable reply is
    /// `InvalidSetResponse`. After sending, the CLI engine returns only `DeviceDesynchronized` or
    /// `CliApplicationCancelled`.
    ///
    /// ```
    /// use nos_connect::errors::{WriteEffect, ConnectionError};
    /// let e = ConnectionError::GnmiStatus { code: 3, message: "value".to_owned(), details: String::new() };
    /// assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
    /// let e = ConnectionError::GnmiStatus { code: 14, message: "outage".to_owned(), details: String::new() };
    /// assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
    /// ```
    pub fn effect_writing(&self) -> WriteEffect {
        match self.cause() {
            ConnectionError::GnmiStatus { code, .. } => match code {
                3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16 => WriteEffect::Unchanged,
                _ => WriteEffect::Uncertain,
            },
            ConnectionError::TimeoutExceeded { operation, .. } => {
                if OPERATIONS_WITHOUT_WRITE.contains(&operation.as_str()) {
                    WriteEffect::Unchanged
                } else {
                    WriteEffect::Uncertain
                }
            }
            ConnectionError::InvalidSetResponse { .. }
            | ConnectionError::DeviceDesynchronized { .. }
            | ConnectionError::CliCommandRefused { .. } => WriteEffect::Uncertain,
            _ => WriteEffect::Unchanged,
        }
    }
}

/// Maximum length of a device message in an error, in characters.
///
/// ```
/// assert_eq!(nos_connect::errors::MESSAGE_LENGTH_MAX, 512);
/// ```
pub const MESSAGE_LENGTH_MAX: usize = 512;

/// Cleans and bounds a text coming from a device before putting it in an error or a trace:
/// control characters (including `\n`, `\r`, ESC) replaced by a space, at most
/// [`MESSAGE_LENGTH_MAX`] characters, `…` appended if truncated. Never panics.
///
/// ```
/// use nos_connect::errors::cap_message;
/// assert_eq!(cap_message("a\x1b[31mb\n"), "a [31mb ");
/// assert!(cap_message(&"x".repeat(2000)).chars().count() <= 513);
/// ```
pub fn cap_message(text: &str) -> String {
    let mut output: String = text
        .chars()
        .take(MESSAGE_LENGTH_MAX)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.chars().count() > MESSAGE_LENGTH_MAX {
        output.push('…');
    }
    output
}

/// Canonical gRPC codes (gNMI 2.5 specification: every gNMI error is a gRPC code).
///
/// ```
/// use nos_connect::errors::codes_grpc;
/// assert_eq!(codes_grpc::UNAUTHENTICATED, 16);
/// assert_eq!(codes_grpc::ABORTED, 10);
/// ```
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

/// Name of the gRPC code (`NOT_FOUND`...), or `UNKNOWN` outside 0 to 16.
///
/// ```
/// use nos_connect::errors::grpc_code_name;
/// assert_eq!(grpc_code_name(5), "NOT_FOUND");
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

/// Error type (`error-type`, RFC 6241 §4.3): layer where the error occurred.
///
/// The variant names are the words of the RFC.
///
/// ```
/// use nos_connect::errors::RpcErrorType;
/// assert_eq!(RpcErrorType::from_text("application").as_text(), "application");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RpcErrorType {
    /// `transport`.
    Transport,
    /// `rpc`.
    Rpc,
    /// `protocol`.
    Protocol,
    /// `application`.
    Application,
    /// Unknown value, kept as received.
    Other(String),
}

impl RpcErrorType {
    /// Reads the text value of `<error-type>`; an unknown value gives `Other`.
    ///
    /// ```
    /// use nos_connect::errors::RpcErrorType;
    /// assert_eq!(RpcErrorType::from_text("rpc"), RpcErrorType::Rpc);
    /// assert_eq!(RpcErrorType::from_text("x"), RpcErrorType::Other("x".to_owned()));
    /// ```
    pub fn from_text(text: &str) -> RpcErrorType {
        match text {
            "transport" => RpcErrorType::Transport,
            "rpc" => RpcErrorType::Rpc,
            "protocol" => RpcErrorType::Protocol,
            "application" => RpcErrorType::Application,
            other => RpcErrorType::Other(other.to_owned()),
        }
    }

    /// Text value of `<error-type>`; reciprocal of [`RpcErrorType::from_text`].
    ///
    /// ```
    /// use nos_connect::errors::RpcErrorType;
    /// assert_eq!(RpcErrorType::Protocol.as_text(), "protocol");
    /// ```
    pub fn as_text(&self) -> &str {
        match self {
            RpcErrorType::Transport => "transport",
            RpcErrorType::Rpc => "rpc",
            RpcErrorType::Protocol => "protocol",
            RpcErrorType::Application => "application",
            RpcErrorType::Other(text) => text,
        }
    }
}

/// Error tag (`error-tag`, RFC 6241 annex A).
///
/// The variant names are the words of the RFC in `CamelCase` (deliberate
/// exception to the French-name rule: these are protocol tokens).
///
/// ```
/// use nos_connect::errors::RpcLabel;
/// assert_eq!(RpcLabel::from_text("lock-denied"), RpcLabel::LockDenied);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RpcLabel {
    /// `in-use`.
    InUse,
    /// `invalid-value`.
    InvalidValue,
    /// `too-big`.
    TooBig,
    /// `missing-attribute`.
    MissingAttribute,
    /// `bad-attribute`.
    BadAttribute,
    /// `unknown-attribute`.
    UnknownAttribute,
    /// `missing-element`.
    MissingElement,
    /// `bad-element`.
    BadElement,
    /// `unknown-element`.
    UnknownElement,
    /// `unknown-namespace`.
    UnknownNamespace,
    /// `access-denied`.
    AccessDenied,
    /// `lock-denied`.
    LockDenied,
    /// `resource-denied`.
    ResourceDenied,
    /// `rollback-failed`.
    RollbackFailed,
    /// `data-exists`.
    DataExists,
    /// `data-missing`.
    DataMissing,
    /// `operation-not-supported`.
    OperationNotSupported,
    /// `operation-failed`.
    OperationFailed,
    /// `partial-operation` (obsolete since RFC 6241, still encountered).
    PartialOperation,
    /// `malformed-message`.
    MalformedMessage,
    /// Unknown value (tag specific to a vendor), kept as received.
    Other(String),
}

impl RpcLabel {
    /// Reads the text value of `<error-tag>`; an unknown value gives `Other`.
    ///
    /// ```
    /// use nos_connect::errors::RpcLabel;
    /// assert_eq!(RpcLabel::from_text("in-use"), RpcLabel::InUse);
    /// ```
    pub fn from_text(text: &str) -> RpcLabel {
        match text {
            "in-use" => RpcLabel::InUse,
            "invalid-value" => RpcLabel::InvalidValue,
            "too-big" => RpcLabel::TooBig,
            "missing-attribute" => RpcLabel::MissingAttribute,
            "bad-attribute" => RpcLabel::BadAttribute,
            "unknown-attribute" => RpcLabel::UnknownAttribute,
            "missing-element" => RpcLabel::MissingElement,
            "bad-element" => RpcLabel::BadElement,
            "unknown-element" => RpcLabel::UnknownElement,
            "unknown-namespace" => RpcLabel::UnknownNamespace,
            "access-denied" => RpcLabel::AccessDenied,
            "lock-denied" => RpcLabel::LockDenied,
            "resource-denied" => RpcLabel::ResourceDenied,
            "rollback-failed" => RpcLabel::RollbackFailed,
            "data-exists" => RpcLabel::DataExists,
            "data-missing" => RpcLabel::DataMissing,
            "operation-not-supported" => RpcLabel::OperationNotSupported,
            "operation-failed" => RpcLabel::OperationFailed,
            "partial-operation" => RpcLabel::PartialOperation,
            "malformed-message" => RpcLabel::MalformedMessage,
            other => RpcLabel::Other(other.to_owned()),
        }
    }

    /// Text value of `<error-tag>`; reciprocal of [`RpcLabel::from_text`].
    ///
    /// ```
    /// use nos_connect::errors::RpcLabel;
    /// assert_eq!(RpcLabel::DataExists.as_text(), "data-exists");
    /// ```
    pub fn as_text(&self) -> &str {
        match self {
            RpcLabel::InUse => "in-use",
            RpcLabel::InvalidValue => "invalid-value",
            RpcLabel::TooBig => "too-big",
            RpcLabel::MissingAttribute => "missing-attribute",
            RpcLabel::BadAttribute => "bad-attribute",
            RpcLabel::UnknownAttribute => "unknown-attribute",
            RpcLabel::MissingElement => "missing-element",
            RpcLabel::BadElement => "bad-element",
            RpcLabel::UnknownElement => "unknown-element",
            RpcLabel::UnknownNamespace => "unknown-namespace",
            RpcLabel::AccessDenied => "access-denied",
            RpcLabel::LockDenied => "lock-denied",
            RpcLabel::ResourceDenied => "resource-denied",
            RpcLabel::RollbackFailed => "rollback-failed",
            RpcLabel::DataExists => "data-exists",
            RpcLabel::DataMissing => "data-missing",
            RpcLabel::OperationNotSupported => "operation-not-supported",
            RpcLabel::OperationFailed => "operation-failed",
            RpcLabel::PartialOperation => "partial-operation",
            RpcLabel::MalformedMessage => "malformed-message",
            RpcLabel::Other(text) => text,
        }
    }
}

/// Severity (`error-severity`, RFC 6241 §4.3).
///
/// ```
/// use nos_connect::errors::RpcSeverity;
/// assert_ne!(RpcSeverity::Error, RpcSeverity::Warning);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcSeverity {
    /// `error`: the operation failed.
    Error,
    /// `warning`: the operation succeeded, with a remark.
    Warning,
}

/// A child element of `<error-info>` (for example `<session-id>` for `lock-denied`,
/// `<bad-element>`, `<bad-namespace>`).
///
/// ```
/// use nos_connect::errors::ElementInfo;
/// let e = ElementInfo { name: "session-id".to_owned(), namespace: None, content: "4".to_owned() };
/// assert_eq!(e.content, "4");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementInfo {
    /// Local name of the element.
    pub name: String,
    /// Namespace (URI) of the element, if declared.
    pub namespace: Option<String>,
    /// Content: the decoded text when the element has
    /// only text, otherwise the inner XML as received.
    pub content: String,
}

/// An `<rpc-error>` (RFC 6241 §4.3), all fields kept.
///
/// `Display`: `rpc-error type=… tag=… severity=…[ app-tag=…][ path=…][ : message]`, without
/// `error-info` (which may be long). `std::error::Error` is implemented.
///
/// ```
/// use nos_connect::errors::{RpcError, RpcLabel, RpcSeverity, RpcErrorType};
///
/// let e = RpcError {
///     error_type: RpcErrorType::Application,
///     label: RpcLabel::InvalidValue,
///     severity: RpcSeverity::Error,
///     label_app: None,
///     path: Some("/ex:conf/ex:nom".to_owned()),
///     message: Some("value refused".to_owned()),
///     info: Vec::new(),
/// };
/// assert!(e.to_string().contains("invalid-value"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "rpc-error type={} tag={} severity={}{}{}{}",
    .error_type.as_text(),
    .label.as_text(),
    if matches!(.severity, RpcSeverity::Warning) { "warning" } else { "error" },
    .label_app.as_ref().map(|a| format!(" app-tag={a}")).unwrap_or_default(),
    .path.as_ref().map(|c| format!(" path={c}")).unwrap_or_default(),
    .message.as_ref().map(|m| format!(" : {m}")).unwrap_or_default()
)]
pub struct RpcError {
    /// `error-type`.
    pub error_type: RpcErrorType,
    /// `error-tag`.
    pub label: RpcLabel,
    /// `error-severity`.
    pub severity: RpcSeverity,
    /// `error-app-tag`, if present.
    pub label_app: Option<String>,
    /// `error-path`, if present (XPath expression as received).
    pub path: Option<String>,
    /// `error-message`, if present.
    pub message: Option<String>,
    /// Children of `error-info`, in order (empty if there is no `error-info`).
    pub info: Vec<ElementInfo>,
}

impl RpcError {
    /// Reads a complete `<rpc-error>` element (bytes of a single element, namespaces resolved).
    ///
    /// - All fields of RFC 6241 §4.3 are read; child order does not matter;
    ///   unknown fields are ignored (RFC 6241 §8, extensions).
    /// - `error-type`, `error-tag` and `error-severity` are mandatory: if one is missing,
    ///   `XmlInvalid` names the field.
    /// - A `error-message` with `xml:lang` is read regardless of language.
    ///
    /// ```no_run
    /// use nos_connect::errors::RpcError;
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let xml = b"<rpc-error xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">\
    ///   <error-type>application</error-type><error-tag>in-use</error-tag>\
    ///   <error-severity>error</error-severity></rpc-error>";
    /// let e = RpcError::from_xml(xml)?;
    /// assert!(e.label_app.is_none());
    /// # Ok(()) }
    /// ```
    pub fn from_xml(element: &[u8]) -> Result<RpcError, ConnectionError> {
        use quick_xml::Reader;
        use quick_xml::events::Event;
        let invalid = |reason: String| ConnectionError::XmlInvalid { reason };
        let text = std::str::from_utf8(element)
            .map_err(|e| invalid(format!("invalid UTF-8: {e}")))?
            .trim();
        // An optional XML declaration is dropped: the element is re-wrapped below.
        let body = if text.starts_with("<?xml") {
            text.find("?>")
                .map(|end| text[end + 2..].trim_start())
                .ok_or_else(|| invalid("unterminated XML declaration".to_owned()))?
        } else {
            text
        };
        // Structural check: a single root element named `rpc-error`, with the three mandatory
        // fields of RFC 6241 §4.3 among its direct children.
        let mut reader = Reader::from_str(body);
        let mut depth = 0usize;
        let mut roots = 0usize;
        let mut seen: Vec<String> = Vec::new();
        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    let local = e.local_name().into_inner().to_owned();
                    if depth == 0 {
                        roots += 1;
                        if local != "rpc-error" || roots > 1 {
                            return Err(invalid(format!(
                                "expected a single <rpc-error> element, found <{local}>"
                            )));
                        }
                    } else if depth == 1 {
                        seen.push(local);
                    }
                    depth += 1;
                }
                Ok(Event::Empty(e)) => {
                    let local = e.local_name().into_inner().to_owned();
                    if depth == 0 {
                        roots += 1;
                        if local != "rpc-error" || roots > 1 {
                            return Err(invalid(format!(
                                "expected a single <rpc-error> element, found <{local}>"
                            )));
                        }
                    } else if depth == 1 {
                        seen.push(local);
                    }
                }
                Ok(Event::End(_)) => depth = depth.saturating_sub(1),
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => return Err(invalid(format!("XML error: {e}"))),
            }
        }
        if roots != 1 {
            return Err(invalid("no <rpc-error> element".to_owned()));
        }
        for field in ["error-type", "error-tag", "error-severity"] {
            if !seen.iter().any(|name| name == field) {
                return Err(invalid(format!(
                    "<rpc-error> without the mandatory field <{field}>"
                )));
            }
        }
        // The reply parser reads an `<rpc-error>` under an `<rpc-reply>` (names are matched
        // without their prefix): wrap, parse, and expect exactly one error.
        let wrapped = format!("<rpc-reply>{body}</rpc-reply>");
        let mut errors = crate::netconf_client::extract_rpc_errors(wrapped.as_bytes())?;
        if errors.len() != 1 {
            return Err(invalid(format!(
                "expected one <rpc-error>, parsed {}",
                errors.len()
            )));
        }
        Ok(errors.remove(0))
    }

    /// `true` if the severity is `warning`.
    ///
    /// ```
    /// # use nos_connect::errors::*;
    /// # fn example(e: &RpcError) -> bool {
    /// e.is_warning()
    /// # }
    /// ```
    pub fn is_warning(&self) -> bool {
        self.severity == RpcSeverity::Warning
    }

    /// Content of the first `error-info` child of this name, if it exists. Used for example to read
    /// the `session-id` of the holder of a refused lock (RFC 6241 §7.5).
    ///
    /// ```
    /// # use nos_connect::errors::*;
    /// # fn example(e: &RpcError) -> Option<&str> {
    /// e.info_text("session-id")
    /// # }
    /// ```
    pub fn info_text(&self, name: &str) -> Option<&str> {
        self.info
            .iter()
            .find(|i| i.name == name)
            .map(|i| i.content.as_str())
    }
}

// ------------------------------------------------------------------------------------------------
// Additions in J7 (WP702 contract): notifications (RFC 5277) and subscriptions (RFC 8639, RFC 8641, gNMI).
// `ConnectionError` above is unchanged; two new enumerations, at the end of the file.
// ------------------------------------------------------------------------------------------------

/// Error of NETCONF notification reception (RFC 5277) and of the local dispatcher
/// `NotificationsFlow` (module `notifications`, WP702 contract § 3).
///
/// Common rules:
///
/// - no device text enters a variant without going through [`cap_message`];
/// - no variant contains the content of a notification (it may carry
///   configuration): only its size, its element name or a short reason;
/// - a transport error or an `<rpc-error>` of the device remains a [`ConnectionError`]
///   complete in [`NotificationError::Connection`] (its nature is tested with
///   [`ConnectionError::cause`]).
///
/// The enumeration is not `#[non_exhaustive]`: any added variant is
/// a contract change reviewed by a human.
///
/// ```
/// use nos_connect::errors::NotificationError;
///
/// let e = NotificationError::InvalidRequest { reason: "stopTime without startTime".to_owned() };
/// assert!(e.to_string().contains("stopTime"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NotificationError {
    /// Size or memory limits that are zero, inconsistent or above the contract ceiling.
    #[error("invalid notification limits")]
    InvalidLimits,

    /// The device does not announce the required capability (`notification`, `interleave`); nothing
    /// was sent (we never subscribe blindly).
    #[error("notification capability missing: {capability}")]
    AbsentCapability {
        /// Short name of the capability (`notification`, `interleave`).
        capability: String,
    },

    /// Unknown stream: from the device (absent from `/netconf/streams`) or from the local dispatcher.
    #[error("unknown notification stream: {flow}")]
    UnknownFlow {
        /// Name of the requested stream (bounded).
        flow: String,
    },

    /// The access control of the local dispatcher denies the subscription to this stream.
    #[error("access denied to stream {flow}: {reason}")]
    AccessDenied {
        /// Name of the stream.
        flow: String,
        /// Short reason, without secret.
        reason: String,
    },

    /// A configured bound is reached (number of subscribers, of subscriptions, of streams).
    #[error("limit reached: {what} (at most {limit})")]
    LimitReached {
        /// What is counted (`subscribers`, `flow`...).
        what: String,
        /// Value of the bound.
        limit: usize,
    },

    /// All subscribers of a stream have their queue full: the notification was delivered to
    /// no one (it remains in the replay history). Publication never blocks.
    #[error("queues full: notification delivered to no subscriber of stream {flow}")]
    FullBuffer {
        /// Name of the stream.
        flow: String,
    },

    /// A notification to publish cannot be encoded as valid XML (RFC 5277 §3.2.2).
    #[error("cannot encode notification: {reason}")]
    Encoding {
        /// Short reason.
        reason: String,
    },

    /// Replay requested (`startTime`) while the stream does not allow it, or date earlier than the
    /// history kept by the local dispatcher.
    #[error("replay not available for stream {flow}")]
    ReplayUnavailable {
        /// Name of the stream.
        flow: String,
    },

    /// Unknown local subscription identifier (never given, or already closed).
    #[error("unknown local subscription: {id}")]
    UnknownSubscription {
        /// Local identifier.
        id: u64,
    },

    /// Request refused **locally, without sending anything**: `stopTime` without `startTime`
    /// (RFC 5277 §2.1.1), `stopTime` before `startTime`, empty or too long stream name.
    #[error("invalid subscription request: {reason}")]
    InvalidRequest {
        /// Precise reason.
        reason: String,
    },

    /// Malformed notification received: malformed XML, root element that is not
    /// `<notification>` of the RFC 5277 namespace, `<eventTime>` absent or invalid, no content,
    /// depth exceeded. The notification is rejected, the session continues.
    #[error("{device}: invalid notification: {reason}")]
    InvalidNotification {
        /// Name of the device.
        device: String,
        /// Short, bounded reason; never the received content.
        reason: String,
    },

    /// The transport reader exceeded `NotificationLimits::max_notification_size` during chunked accumulation,
    /// before keeping a complete frame. The excess is not accumulated;
    /// if framing cannot resume cleanly, the session is closed.
    #[error("{device}: notification too large (limit {limit} bytes)")]
    NotificationTooBig {
        /// Name of the device.
        device: String,
        /// Configured bound, in bytes.
        limit: usize,
    },

    /// RFC 3339 date-time (`eventTime`, `startTime`, `stopTime`) unreadable.
    #[error("invalid date-time: '{text}'")]
    InvalidDate {
        /// Received text, cleaned and bounded to 64 characters.
        text: String,
    },

    /// The notification session is closed (close requested, unresumed disconnection, or
    /// receiver stopped).
    #[error("notification session closed")]
    ClosedSession,

    /// Transport error, of `<hello>` or `<rpc-error>` returned by the device (for example
    /// `resource-denied` for a second `<create-subscription>` without `:interleave`), kept
    /// as is.
    #[error("notifications : {0}")]
    Connection(#[from] ConnectionError),
}

/// Error of dynamic subscriptions (RFC 8639, YANG-Push RFC 8641, gNMI `Subscribe`), module
/// `subscriptions` (WP702 contract § 4).
///
/// Same rules as [`NotificationError`]: bounded texts, no configuration content,
/// transport error kept whole.
///
/// ```
/// use nos_connect::errors::SubscriptionError;
///
/// let e = SubscriptionError::AbsentCapability { capability: "ietf-yang-push".to_owned() };
/// assert!(e.to_string().contains("ietf-yang-push"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SubscriptionError {
    /// Invalid or inconsistent message limits or memory budgets, or outside the contract.
    #[error("invalid subscription limits")]
    InvalidLimits,

    /// Subscription parameter outside the admitted domain (zero period or greater than 24 h).
    #[error("invalid subscription parameters")]
    InvalidRequest,

    /// Selection filter refused locally (empty or too long XPath, malformed subtree,
    /// gNMI path with a forbidden wildcard, datastore not permitted); nothing was sent.
    #[error("invalid subscription filter: {reason}")]
    InvalidFilter {
        /// Precise reason.
        reason: String,
    },

    /// A local consumer tries to delete or modify a subscription it did not create
    /// (`SessionId` different), or the device refuses for permissions (`access-denied`).
    #[error("access denied to subscription: {reason}")]
    AccessDenied {
        /// Short reason.
        reason: String,
    },

    /// The device does not announce what is needed (`ietf-subscribed-notifications`,
    /// `ietf-yang-push`, `:interleave`, `ON_CHANGE` gNMI); nothing was sent. **Fallback** signal
    /// for `nos-devices` (periodic polling).
    #[error("subscription capability missing: {capability}")]
    AbsentCapability {
        /// Name of the missing capability or module.
        capability: String,
    },

    /// Unknown local subscription identifier (never given, or ended).
    #[error("unknown subscription: {id}")]
    UnknownSubscription {
        /// Local identifier.
        id: u64,
    },

    /// Modification refused: change of trigger type, gNMI subscription (which cannot be
    /// modified, `gNMI-spec-3.5.1.1-MUST-2`), ended subscription, empty modification.
    #[error("invalid subscription change: {reason}")]
    InvalidModification {
        /// Precise reason.
        reason: String,
    },

    /// The queues of the local consumers are all full: the change was delivered to no one
    /// (overflow policy of contract § 2.4); nothing is blocked.
    #[error("queues full: change delivered to no consumer")]
    FullBuffer,

    /// A configured bound is reached (number of subscriptions, edits per patch...).
    #[error("limit reached: {what} (at most {limit})")]
    LimitReached {
        /// What is counted.
        what: String,
        /// Value of the bound.
        limit: usize,
    },

    /// Terminal protocol refusal of a subscription (NETCONF RPC or gRPC status `Subscribe`);
    /// `indices` carries the suggestions read from `<error-info>`. gNMI `INVALID_ARGUMENT` for a
    /// syntactically invalid path is converted to `InvalidFilter`; a nonexistent path into
    /// `STREAM` does not terminate the RPC and does not produce an update. `PERMISSION_DENIED` becomes
    /// `AccessDenied`. A refused subscription is not kept; a terminal stream is never reused.
    #[error("subscription refused by device: {pattern}")]
    Rejected {
        /// Identity of the reason (`ietf-subscribed-notifications:...`, `ietf-yang-push:...`) or
        /// name of the gRPC code; bounded.
        pattern: String,
        /// Device hints for a new request.
        indices: RejectionIndices,
    },

    /// YANG-Push update, YANG patch or `SubscribeResponse` message unreadable or out of bounds.
    /// The subscription goes into resynchronization; the session continues.
    #[error("invalid subscription update: {reason}")]
    InvalidUpdate {
        /// Short reason; never the received content.
        reason: String,
    },

    /// Error of the notification layer (dedicated session, reception).
    #[error("subscription: {0}")]
    Notification(#[from] NotificationError),

    /// Transport error or `<rpc-error>` without usable hints.
    #[error("subscription: {0}")]
    Connection(#[from] ConnectionError),
}

/// Hints returned by the device refusing a subscription (RFC 8639 §2.4.2 and RFC 8641 §3.8:
/// `establish-subscription-stream-error-info`, `establish-subscription-datastore-error-info`).
/// All fields are optional; an unknown field is ignored.
///
/// ```
/// use nos_connect::errors::RejectionIndices;
/// let i = RejectionIndices::default();
/// assert!(i.period_min_cs.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RejectionIndices {
    /// Minimum accepted period, in centiseconds (`period-hint`).
    pub period_min_cs: Option<u32>,
    /// Minimum accepted dampening period, in centiseconds (`dampening-period-hint`).
    pub damping_min_cs: Option<u32>,
    /// Suggested filter (`filter-failure-hint`), bounded to 512 characters.
    pub filter_suggested: Option<String>,
    /// Proposed revised replay start date, RFC 3339 text (`replay-start-time-hint`).
    pub suggested_replay_start: Option<String>,
}
