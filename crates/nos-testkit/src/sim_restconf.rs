//! In-memory TLS RESTCONF simulator (independent oracle for `WP1119` / `WP1120`).
//!
//! WP1101 contract (section 9), implemented by WP1119. The server speaks HTTP/1.1 over TLS
//! (`rustls`) on the loopback interface, with a certificate generated at every start
//! (`rcgen`). The data store is a JSON tree indexed by resource path (RFC 8040, RFC 7951);
//! YANG-patch (RFC 8072) is optional.
//!
//! The skeleton configuration has no field for RPC scripts, notifications, the module list,
//! the YANG-patch switch, the body size limit or the state-data nodes. They are read from
//! reserved top-level members of `initial_data`, which are never served as data:
//!
//! - `nos-sim:options`: `{ "yang-patch": bool, "max-body-bytes": number, "nonconfig": [names] }`;
//! - `nos-sim:rpcs`: `{ "<module>:<rpc>": <full output body or null> }`;
//! - `nos-sim:notifications`: array of JSON notifications, delivered in order on the stream;
//! - `nos-sim:modules`: array of module names listed by `ietf-yang-library`.
//!
//! This module never depends on `nos-connect` or `nos-adapter` (`BRIEF-TECH-13`), and is never
//! shipped with the server. No credential is ever kept in the request journal, an error
//! message or a `Debug` output.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// Error produced by the RESTCONF simulator.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SimulatorError {
    /// Network listen failure or TLS generation failure.
    #[error("RESTCONF simulator network/TLS error: {reason}")]
    Network {
        /// Sanitized detail.
        reason: String,
    },

    /// Invalid JSON state or configuration.
    #[error("invalid RESTCONF simulator data: {reason}")]
    InvalidData {
        /// Validation detail.
        reason: String,
    },

    /// Operation not supported by the simulator.
    #[error("RESTCONF simulator not implemented ({operation}): delivered by WP1119")]
    NotSupported {
        /// Operation invoked.
        operation: String,
    },
}

/// HTTP/TLS or RESTCONF failure that can be injected on demand into the simulator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulatedFailure {
    /// Returns a fixed HTTP status (`412`, `429`, `500`, `503`...).
    HttpStatus {
        /// HTTP code to return.
        status: u16,
        /// Optional JSON body.
        body: Option<String>,
    },
    /// Adds latency before the response.
    Delay {
        /// Duration of the injected delay.
        duration: Duration,
    },
    /// Cuts the TCP connection without sending an HTTP response.
    ConnectionCut,
    /// Sends a malformed JSON body.
    InvalidJson,
}

/// Entry of the log of HTTP requests received by the RESTCONF simulator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestconfLogEntry {
    /// HTTP method (`GET`, `PUT`, `POST`, `PATCH`, `DELETE`).
    pub method: String,
    /// Full path and query received.
    pub path: String,
    /// Raw body (without the `Authorization` header).
    pub body: String,
}

/// Startup parameters of a RESTCONF simulator.
#[derive(Clone)]
pub struct SimRestconfConfig {
    /// Logical name of the simulated device.
    pub name: String,
    /// RESTCONF root exposed through `/.well-known/host-meta` (`/restconf` by default).
    pub root_path: String,
    /// Initial JSON tree of the configuration store.
    pub initial_data: Value,
    /// Authorized credentials (`user -> password`) if Basic Auth is enabled.
    pub basic_users: BTreeMap<String, String>,
    /// Accepted Bearer tokens.
    pub bearer_tokens: Vec<String>,
    /// Requires a valid mTLS client certificate.
    pub require_mtls: bool,
}

impl fmt::Debug for SimRestconfConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimRestconfConfig")
            .field("name", &self.name)
            .field("root_path", &self.root_path)
            .field("basic_users", &self.basic_users.keys().collect::<Vec<_>>())
            .field("bearer_tokens", &self.bearer_tokens.len())
            .field("require_mtls", &self.require_mtls)
            .finish_non_exhaustive()
    }
}

impl Default for SimRestconfConfig {
    fn default() -> Self {
        Self {
            name: "sim-restconf-1".to_owned(),
            root_path: "/restconf".to_owned(),
            initial_data: Value::Object(Map::new()),
            basic_users: BTreeMap::new(),
            bearer_tokens: Vec::new(),
            require_mtls: false,
        }
    }
}

/// Administration handle of a running RESTCONF simulator.
pub struct SimRestconfHandle {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    fingerprint: String,
    ctx: Arc<Ctx>,
    task: JoinHandle<()>,
}

impl fmt::Debug for SimRestconfHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimRestconfHandle")
            .field("addr", &self.addr)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Drop for SimRestconfHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl SimRestconfHandle {
    /// Local TCP listen address.
    pub fn address(&self) -> SocketAddr {
        self.addr
    }

    /// CA certificate in PEM format letting the tested client validate the server.
    pub fn ca_pem(&self) -> &[u8] {
        &self.ca_pem
    }

    /// Hexadecimal SHA-256 fingerprint of the server certificate.
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint
    }

    /// Returns a copy of the log of HTTP requests received (secrets redacted).
    pub async fn log(&self) -> Vec<RestconfLogEntry> {
        self.ctx.lock().log.clone()
    }

    /// Changes the server configuration out of band and rotates the current `ETag`.
    ///
    /// The data tree is replaced; reserved `nos-sim:` members of `new_data` are ignored. The
    /// new `ETag` is returned. The change is not a request and is not logged.
    pub async fn change_out_of_band(&self, new_data: Value) -> Result<String, SimulatorError> {
        let Value::Object(map) = new_data else {
            return Err(SimulatorError::InvalidData {
                reason: "the data tree must be a JSON object".to_owned(),
            });
        };
        let data: Map<String, Value> = map
            .into_iter()
            .filter(|(key, _)| !key.starts_with(RESERVED_PREFIX))
            .collect();
        let mut state = self.ctx.lock();
        state.data = Value::Object(data);
        state.revision += 1;
        Ok(state.etag())
    }

    /// Injects a failure that applies to the next request received.
    pub async fn inject(&self, failure: SimulatedFailure) {
        self.ctx.lock().faults.push_back(failure);
    }

    /// Cleanly stops the simulated RESTCONF server.
    pub async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

/// Startup entry point of the RESTCONF simulator.
#[derive(Debug, Default)]
pub struct SimRestconf;

impl SimRestconf {
    /// Starts a TLS RESTCONF simulator listening on `127.0.0.1:0`.
    pub async fn start(config: SimRestconfConfig) -> Result<SimRestconfHandle, SimulatorError> {
        let (settings, data) = Settings::from_config(&config)?;
        let tls = build_tls(config.require_mtls)?;
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| network_error(&format!("listen failed: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| network_error(&format!("local address unavailable: {e}")))?;
        let ctx = Arc::new(Ctx {
            settings,
            state: Mutex::new(State {
                data,
                revision: 1,
                salt: salt(),
                faults: VecDeque::new(),
                log: Vec::new(),
            }),
        });
        let task = tokio::spawn(accept_loop(listener, tls.acceptor, Arc::clone(&ctx)));
        Ok(SimRestconfHandle {
            addr,
            ca_pem: tls.ca_pem,
            fingerprint: tls.fingerprint,
            ctx,
            task,
        })
    }
}

// ------------------------------------------------------------------------------------------
// Constants
// ------------------------------------------------------------------------------------------

const RESERVED_PREFIX: &str = "nos-sim:";
const YANG_DATA: &str = "application/yang-data+json";
const YANG_PATCH: &str = "application/yang-patch+json";
const STREAM_PATH: &str = "/streams/NETCONF/JSON";
const DEFAULT_MAX_BODY: usize = 1_048_576;
const MAX_HEAD: usize = 16_384;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const DRAIN_LIMIT: usize = 8 * 1_048_576;
const STREAM_HOLD: Duration = Duration::from_secs(600);

// ------------------------------------------------------------------------------------------
// Shared state
// ------------------------------------------------------------------------------------------

struct Settings {
    root_path: String,
    basic_users: BTreeMap<String, String>,
    bearer_tokens: Vec<String>,
    rpcs: BTreeMap<String, Option<Value>>,
    notifications: Vec<Value>,
    modules: Vec<String>,
    yang_patch: bool,
    max_body: usize,
    nonconfig: Vec<String>,
}

struct State {
    data: Value,
    revision: u64,
    salt: String,
    faults: VecDeque<SimulatedFailure>,
    log: Vec<RestconfLogEntry>,
}

impl State {
    fn etag(&self) -> String {
        format!("\"{}-{}\"", self.salt, self.revision)
    }
}

struct Ctx {
    settings: Settings,
    state: Mutex<State>,
}

impl Ctx {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, method: &str, path: &str, body: &[u8]) {
        self.lock().log.push(RestconfLogEntry {
            method: method.to_owned(),
            path: path.to_owned(),
            body: String::from_utf8_lossy(body).into_owned(),
        });
    }

    fn next_fault(&self) -> Option<SimulatedFailure> {
        self.lock().faults.pop_front()
    }
}

fn salt() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{:x}", nanos & 0x00ff_ffff_ffff)
}

fn invalid_data(reason: &str) -> SimulatorError {
    SimulatorError::InvalidData {
        reason: reason.to_owned(),
    }
}

fn network_error(reason: &str) -> SimulatorError {
    SimulatorError::Network {
        reason: reason.to_owned(),
    }
}

impl Settings {
    /// Splits the configuration into immutable settings and the data tree.
    fn from_config(config: &SimRestconfConfig) -> Result<(Settings, Value), SimulatorError> {
        let Value::Object(initial) = &config.initial_data else {
            return Err(invalid_data("initial_data must be a JSON object"));
        };
        let root_path = config.root_path.trim_end_matches('/').to_owned();
        if !root_path.starts_with('/') || root_path.contains(['?', ' ']) {
            return Err(invalid_data("root_path must be an absolute path"));
        }
        let mut data = Map::new();
        for (key, value) in initial {
            if !key.starts_with(RESERVED_PREFIX) {
                data.insert(key.clone(), value.clone());
            }
        }
        let mut yang_patch = false;
        let mut max_body = DEFAULT_MAX_BODY;
        let mut nonconfig = Vec::new();
        if let Some(options) = initial.get("nos-sim:options") {
            let Value::Object(options) = options else {
                return Err(invalid_data("nos-sim:options must be an object"));
            };
            if let Some(flag) = options.get("yang-patch") {
                yang_patch = flag
                    .as_bool()
                    .ok_or_else(|| invalid_data("yang-patch must be a boolean"))?;
            }
            if let Some(limit) = options.get("max-body-bytes") {
                max_body = limit
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| invalid_data("max-body-bytes must be a number"))?;
            }
            if let Some(names) = options.get("nonconfig") {
                nonconfig = string_list(names, "nonconfig")?;
            }
        }
        let mut rpcs = BTreeMap::new();
        if let Some(scripted) = initial.get("nos-sim:rpcs") {
            let Value::Object(scripted) = scripted else {
                return Err(invalid_data("nos-sim:rpcs must be an object"));
            };
            for (name, output) in scripted {
                let output = match output {
                    Value::Null => None,
                    Value::Object(_) => Some(output.clone()),
                    _ => return Err(invalid_data("an rpc output must be an object or null")),
                };
                rpcs.insert(name.clone(), output);
            }
        }
        let notifications = match initial.get("nos-sim:notifications") {
            None => Vec::new(),
            Some(Value::Array(items)) => items.clone(),
            Some(_) => return Err(invalid_data("nos-sim:notifications must be an array")),
        };
        let modules = match initial.get("nos-sim:modules") {
            None => Vec::new(),
            Some(names) => string_list(names, "nos-sim:modules")?,
        };
        let settings = Settings {
            root_path,
            basic_users: config.basic_users.clone(),
            bearer_tokens: config.bearer_tokens.clone(),
            rpcs,
            notifications,
            modules,
            yang_patch,
            max_body,
            nonconfig,
        };
        Ok((settings, Value::Object(data)))
    }

    fn auth_required(&self) -> bool {
        !self.basic_users.is_empty() || !self.bearer_tokens.is_empty()
    }

    fn is_nonconfig(&self, key: &str) -> bool {
        self.nonconfig.iter().any(|n| names_match(n, key))
    }
}

fn string_list(value: &Value, what: &str) -> Result<Vec<String>, SimulatorError> {
    let Value::Array(items) = value else {
        return Err(invalid_data(&format!("{what} must be an array of strings")));
    };
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid_data(&format!("{what} must be an array of strings")))
        })
        .collect()
}

// ------------------------------------------------------------------------------------------
// TLS material
// ------------------------------------------------------------------------------------------

struct TlsMaterial {
    acceptor: TlsAcceptor,
    ca_pem: Vec<u8>,
    fingerprint: String,
}

fn make_ca(common_name: &str) -> Result<CertifiedIssuer<'static, KeyPair>, SimulatorError> {
    let key = KeyPair::generate().map_err(|_| network_error("CA key generation failed"))?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|_| network_error("CA parameters rejected"))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    params.distinguished_name = name;
    CertifiedIssuer::self_signed(params, key)
        .map_err(|_| network_error("CA certificate generation failed"))
}

fn build_tls(require_mtls: bool) -> Result<TlsMaterial, SimulatorError> {
    let ca = make_ca("nos-sim-restconf test authority")?;
    let server_key =
        KeyPair::generate().map_err(|_| network_error("server key generation failed"))?;
    let mut params = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .map_err(|_| network_error("server certificate parameters rejected"))?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "nos-sim-restconf server");
    params.distinguished_name = name;
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let server = params
        .signed_by(&server_key, &ca)
        .map_err(|_| network_error("server certificate signature failed"))?;
    let cert_der: CertificateDer<'static> = server.der().clone();
    let fingerprint = Sha256::digest(cert_der.as_ref())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der()));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| network_error("TLS protocol versions unavailable"))?;
    let builder = if require_mtls {
        // A separate authority that signs nothing: no client certificate can satisfy it.
        let client_ca = make_ca("nos-sim-restconf client authority")?;
        let mut roots = RootCertStore::empty();
        roots
            .add(client_ca.der().clone())
            .map_err(|_| network_error("client authority rejected"))?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| network_error("client verifier unavailable"))?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let config = builder
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|_| network_error("server certificate rejected"))?;
    Ok(TlsMaterial {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        ca_pem: ca.pem().into_bytes(),
        fingerprint,
    })
}

// ------------------------------------------------------------------------------------------
// HTTP types
// ------------------------------------------------------------------------------------------

struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

struct Response {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Response {
    fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type", YANG_DATA.to_owned())],
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }

    fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

enum Outcome {
    Reply(Response),
    Stream,
}

struct ApiError {
    status: u16,
    kind: &'static str,
    tag: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: u16, kind: &'static str, tag: &'static str, message: &str) -> Self {
        Self {
            status,
            kind,
            tag,
            message: message.to_owned(),
        }
    }

    fn entry(&self) -> Value {
        json!({
            "error-type": self.kind,
            "error-tag": self.tag,
            "error-message": self.message,
        })
    }

    fn into_response(self) -> Response {
        let body = json!({ "ietf-restconf:errors": { "error": [self.entry()] } });
        Response::json(self.status, &body)
    }
}

fn missing(message: &str) -> ApiError {
    ApiError::new(404, "application", "data-missing", message)
}

fn invalid(message: &str) -> ApiError {
    ApiError::new(400, "protocol", "invalid-value", message)
}

fn malformed(message: &str) -> ApiError {
    ApiError::new(400, "protocol", "malformed-message", message)
}

fn exists(message: &str) -> ApiError {
    ApiError::new(409, "application", "data-exists", message)
}

fn unsupported_media(message: &str) -> ApiError {
    ApiError::new(415, "protocol", "invalid-value", message)
}

fn not_allowed(message: &str) -> ApiError {
    ApiError::new(405, "protocol", "operation-not-supported", message)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

// ------------------------------------------------------------------------------------------
// Connection handling
// ------------------------------------------------------------------------------------------

struct Conn {
    stream: TlsStream<TcpStream>,
    buf: Vec<u8>,
}

enum ReadFailure {
    Closed,
    Reply(Response),
}

enum BodyFailure {
    Closed,
    Malformed,
    TooLarge { pending: usize },
}

struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    content_length: Option<usize>,
    chunked: bool,
}

impl Conn {
    async fn fill(&mut self) -> std::io::Result<usize> {
        let mut tmp = [0_u8; 4096];
        let n = self.stream.read(&mut tmp).await?;
        self.buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
        Ok(n)
    }

    async fn fill_to(&mut self, wanted: usize) -> Result<(), BodyFailure> {
        while self.buf.len() < wanted {
            match self.fill().await {
                Ok(0) | Err(_) => return Err(BodyFailure::Closed),
                Ok(_) => {}
            }
        }
        Ok(())
    }

    async fn read_line(&mut self) -> Result<String, BodyFailure> {
        loop {
            if let Some(pos) = find_subslice(&self.buf, b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..pos + 2).collect();
                let text = line.get(..pos).unwrap_or(&[]);
                return Ok(String::from_utf8_lossy(text).into_owned());
            }
            if self.buf.len() > 4096 {
                return Err(BodyFailure::Malformed);
            }
            match self.fill().await {
                Ok(0) | Err(_) => return Err(BodyFailure::Closed),
                Ok(_) => {}
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn bad_head(message: &str) -> ReadFailure {
    ReadFailure::Reply(malformed(message).into_response())
}

async fn read_head(conn: &mut Conn) -> Result<Head, ReadFailure> {
    loop {
        if let Some(end) = find_subslice(&conn.buf, b"\r\n\r\n") {
            let raw: Vec<u8> = conn.buf.drain(..end + 4).collect();
            return parse_head(raw.get(..end).unwrap_or(&[]));
        }
        if conn.buf.len() > MAX_HEAD {
            return Err(ReadFailure::Reply(
                ApiError::new(431, "protocol", "invalid-value", "request head too large")
                    .into_response(),
            ));
        }
        match conn.fill().await {
            Ok(0) | Err(_) => return Err(ReadFailure::Closed),
            Ok(_) => {}
        }
    }
}

fn parse_head(raw: &[u8]) -> Result<Head, ReadFailure> {
    let text = std::str::from_utf8(raw).map_err(|_| bad_head("request head is not text"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad_head("malformed request line"));
    };
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(bad_head("malformed method"));
    }
    if !target.starts_with('/') || !version.starts_with("HTTP/1.") {
        return Err(bad_head("malformed request line"));
    }
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| bad_head("malformed header"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        if name == "content-length" {
            let parsed: usize = value
                .parse()
                .map_err(|_| bad_head("malformed content-length"))?;
            if content_length.is_some_and(|previous| previous != parsed) {
                return Err(bad_head("conflicting content-length"));
            }
            content_length = Some(parsed);
        } else if name == "transfer-encoding" {
            if value.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err(bad_head("unsupported transfer encoding"));
            }
        }
        headers.push((name, value));
    }
    if chunked && content_length.is_some() {
        return Err(bad_head("both content-length and chunked encoding"));
    }
    Ok(Head {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        content_length,
        chunked,
    })
}

async fn read_body(conn: &mut Conn, head: &Head, max: usize) -> Result<Vec<u8>, BodyFailure> {
    let expect_continue = head
        .headers
        .iter()
        .any(|(k, v)| k == "expect" && v.eq_ignore_ascii_case("100-continue"));
    if head.chunked {
        if expect_continue {
            let _ = conn
                .stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await;
        }
        return read_chunked(conn, max).await;
    }
    let length = head.content_length.unwrap_or(0);
    if length > max {
        return Err(BodyFailure::TooLarge {
            pending: length.saturating_sub(conn.buf.len()),
        });
    }
    if length > 0 && expect_continue && conn.buf.is_empty() {
        let _ = conn
            .stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await;
    }
    conn.fill_to(length).await?;
    Ok(conn.buf.drain(..length).collect())
}

async fn read_chunked(conn: &mut Conn, max: usize) -> Result<Vec<u8>, BodyFailure> {
    let mut body = Vec::new();
    loop {
        let line = conn.read_line().await?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| BodyFailure::Malformed)?;
        if size == 0 {
            loop {
                if conn.read_line().await?.is_empty() {
                    return Ok(body);
                }
            }
        }
        match body.len().checked_add(size) {
            Some(total) if total <= max => {}
            _ => return Err(BodyFailure::TooLarge { pending: 0 }),
        }
        conn.fill_to(size + 2).await?;
        body.extend(conn.buf.drain(..size));
        let terminator: Vec<u8> = conn.buf.drain(..2).collect();
        if terminator != b"\r\n" {
            return Err(BodyFailure::Malformed);
        }
    }
}

async fn send_response(conn: &mut Conn, response: &Response, head_only: bool) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason(response.status)
    );
    for (name, value) in &response.headers {
        let clean: String = value.chars().filter(|c| !c.is_control()).collect();
        head.push_str(&format!("{name}: {clean}\r\n"));
    }
    if response.status >= 200 && response.status != 204 && response.status != 304 {
        head.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut out = head.into_bytes();
    if !head_only {
        out.extend_from_slice(&response.body);
    }
    let _ = tokio::time::timeout(WRITE_TIMEOUT, async {
        conn.stream.write_all(&out).await?;
        conn.stream.flush().await
    })
    .await;
}

async fn finish(conn: &mut Conn) {
    let _ = tokio::time::timeout(WRITE_TIMEOUT, conn.stream.shutdown()).await;
}

/// Reads and discards the rest of an oversized body so the answer reaches the client.
async fn drain(conn: &mut Conn, pending: usize) {
    let mut remaining = pending.min(DRAIN_LIMIT);
    let mut sink = [0_u8; 4096];
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
        while remaining > 0 {
            match conn.stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => remaining = remaining.saturating_sub(n),
            }
        }
    })
    .await;
}

async fn accept_loop(listener: TcpListener, acceptor: TlsAcceptor, ctx: Arc<Ctx>) {
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((tcp, _)) => {
                    tasks.spawn(serve_connection(tcp, acceptor.clone(), Arc::clone(&ctx)));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

async fn serve_connection(tcp: TcpStream, acceptor: TlsAcceptor, ctx: Arc<Ctx>) {
    let _ = tcp.set_nodelay(true);
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
        Ok(Ok(stream)) => stream,
        _ => return,
    };
    let mut conn = Conn {
        stream,
        buf: Vec::new(),
    };
    let head = match tokio::time::timeout(READ_TIMEOUT, read_head(&mut conn)).await {
        Ok(Ok(head)) => head,
        Ok(Err(ReadFailure::Reply(response))) => {
            send_response(&mut conn, &response, false).await;
            finish(&mut conn).await;
            return;
        }
        _ => return,
    };
    let head_only = head.method == "HEAD";
    let body = match tokio::time::timeout(
        READ_TIMEOUT,
        read_body(&mut conn, &head, ctx.settings.max_body),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(failure)) => {
            ctx.record(&head.method, &head.target, b"");
            let (response, pending) = match failure {
                BodyFailure::Closed => return,
                BodyFailure::Malformed => (malformed("malformed request body").into_response(), 0),
                BodyFailure::TooLarge { pending } => (
                    ApiError::new(413, "protocol", "too-big", "request body too large")
                        .into_response(),
                    pending,
                ),
            };
            send_response(&mut conn, &response, head_only).await;
            drain(&mut conn, pending).await;
            finish(&mut conn).await;
            return;
        }
        Err(_) => return,
    };
    ctx.record(&head.method, &head.target, &body);
    let request = Request {
        method: head.method,
        target: head.target,
        headers: head.headers,
        body,
    };

    let mut corrupt = false;
    match ctx.next_fault() {
        None => {}
        Some(SimulatedFailure::ConnectionCut) => return,
        Some(SimulatedFailure::Delay { duration }) => tokio::time::sleep(duration).await,
        Some(SimulatedFailure::InvalidJson) => corrupt = true,
        Some(SimulatedFailure::HttpStatus { status, body }) => {
            let response = fault_response(status, body);
            send_response(&mut conn, &response, head_only).await;
            finish(&mut conn).await;
            return;
        }
    }

    match route(&ctx, &request) {
        Outcome::Reply(mut response) => {
            if corrupt {
                corrupt_body(&mut response);
            }
            send_response(&mut conn, &response, head_only).await;
            finish(&mut conn).await;
        }
        Outcome::Stream => stream_events(&mut conn, &ctx.settings.notifications).await,
    }
}

fn fault_response(status: u16, body: Option<String>) -> Response {
    let status = if (200..600).contains(&status) {
        status
    } else {
        500
    };
    match body {
        Some(text) => Response {
            status,
            headers: vec![("Content-Type", YANG_DATA.to_owned())],
            body: text.into_bytes(),
        },
        None if status >= 400 => {
            ApiError::new(status, "protocol", "operation-failed", "injected failure")
                .into_response()
        }
        None => Response::empty(status),
    }
}

/// Makes the JSON body of a response invalid by cutting its last byte.
fn corrupt_body(response: &mut Response) {
    if response.body.is_empty() {
        response.body = b"{".to_vec();
        if response.status == 204 {
            response.status = 200;
            response
                .headers
                .push(("Content-Type", YANG_DATA.to_owned()));
        }
    } else {
        response.body.pop();
    }
}

async fn stream_events(conn: &mut Conn, events: &[Value]) {
    let mut out = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
        .to_vec();
    for event in events {
        let text = serde_json::to_string(event).unwrap_or_default();
        out.extend_from_slice(format!("data: {text}\n\n").as_bytes());
    }
    let written = tokio::time::timeout(WRITE_TIMEOUT, async {
        conn.stream.write_all(&out).await?;
        conn.stream.flush().await
    })
    .await;
    if !matches!(written, Ok(Ok(()))) {
        return;
    }
    // Hold the stream open until the client goes away.
    let mut sink = [0_u8; 256];
    loop {
        match tokio::time::timeout(STREAM_HOLD, conn.stream.read(&mut sink)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => break,
        }
    }
}

// ------------------------------------------------------------------------------------------
// Authentication
// ------------------------------------------------------------------------------------------

fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = u8::from(left.len() != right.len());
    for i in 0..left.len().max(right.len()) {
        let a = left.get(i).copied().unwrap_or(0);
        let b = right.get(i).copied().unwrap_or(0);
        diff |= a ^ b;
    }
    diff == 0
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut accumulator: u32 = 0;
    let mut bits = 0_u32;
    for byte in input.trim_end_matches('=').bytes() {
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
            out.push(u8::try_from((accumulator >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

fn authorized(settings: &Settings, header: Option<&str>) -> bool {
    if !settings.auth_required() {
        return true;
    }
    let Some((scheme, credentials)) = header.and_then(|h| h.split_once(' ')) else {
        return false;
    };
    let credentials = credentials.trim();
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = base64_decode(credentials).and_then(|raw| String::from_utf8(raw).ok());
        let Some(text) = decoded else {
            return false;
        };
        let Some((user, password)) = text.split_once(':') else {
            return false;
        };
        let mut accepted = false;
        for (known_user, known_password) in &settings.basic_users {
            let same_user = ct_eq(known_user.as_bytes(), user.as_bytes());
            let same_password = ct_eq(known_password.as_bytes(), password.as_bytes());
            accepted |= same_user & same_password;
        }
        accepted
    } else if scheme.eq_ignore_ascii_case("bearer") {
        let mut accepted = false;
        for token in &settings.bearer_tokens {
            accepted |= ct_eq(token.as_bytes(), credentials.as_bytes());
        }
        accepted
    } else {
        false
    }
}

fn unauthorized(settings: &Settings) -> Response {
    let mut response =
        ApiError::new(401, "protocol", "access-denied", "authentication required").into_response();
    if !settings.basic_users.is_empty() {
        response = response.with("WWW-Authenticate", "Basic realm=\"restconf\"");
    }
    if !settings.bearer_tokens.is_empty() {
        response = response.with("WWW-Authenticate", "Bearer realm=\"restconf\"");
    }
    response
}

// ------------------------------------------------------------------------------------------
// Routing
// ------------------------------------------------------------------------------------------

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%' {
            let hex = input.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                percent_decode(key).unwrap_or_else(|| key.to_owned()),
                percent_decode(value).unwrap_or_else(|| value.to_owned()),
            )
        })
        .collect()
}

/// Returns the rest of `path` after `prefix` when `prefix` ends on a segment boundary.
fn after_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    (rest.is_empty() || rest.starts_with('/')).then_some(rest)
}

fn route(ctx: &Ctx, req: &Request) -> Outcome {
    let (path, query) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));
    let method = req.method.as_str();
    let settings = &ctx.settings;

    if path == "/.well-known/host-meta" {
        return Outcome::Reply(host_meta(settings, method));
    }
    if !authorized(settings, req.header("authorization")) {
        return Outcome::Reply(unauthorized(settings));
    }
    if path == STREAM_PATH {
        if method != "GET" {
            return Outcome::Reply(method_not_allowed("GET"));
        }
        let accept = req.header("accept").unwrap_or("*/*").to_ascii_lowercase();
        if !(accept.contains("text/event-stream") || accept.contains("*/*")) {
            return Outcome::Reply(
                ApiError::new(406, "protocol", "invalid-value", "event stream expected")
                    .into_response(),
            );
        }
        return Outcome::Stream;
    }
    if let Some(rest) = after_prefix(path, &settings.root_path) {
        let response = if let Some(raw) = after_prefix(rest, "/data") {
            handle_data(ctx, req, raw, query)
        } else if let Some(raw) = after_prefix(rest, "/operations") {
            handle_operations(ctx, req, raw)
        } else if rest.is_empty() || rest == "/" {
            read_only(req, || {
                json!({ "ietf-restconf:restconf": {
                    "data": {},
                    "operations": {},
                    "yang-library-version": "2019-01-04",
                } })
            })
        } else if rest == "/yang-library-version" {
            read_only(
                req,
                || json!({ "ietf-restconf:yang-library-version": "2019-01-04" }),
            )
        } else {
            missing("no such resource").into_response()
        };
        return Outcome::Reply(response);
    }
    Outcome::Reply(missing("no such resource").into_response())
}

fn method_not_allowed(allow: &str) -> Response {
    not_allowed("method not allowed on this resource")
        .into_response()
        .with("Allow", allow)
}

fn host_meta(settings: &Settings, method: &str) -> Response {
    if method != "GET" && method != "HEAD" {
        return method_not_allowed("GET, HEAD");
    }
    let body = format!(
        "<XRD xmlns='http://docs.oasis-open.org/ns/xri/xrd-1.0'><Link rel='restconf' href='{}'/></XRD>",
        settings.root_path
    );
    Response {
        status: 200,
        headers: vec![("Content-Type", "application/xrd+xml".to_owned())],
        body: body.into_bytes(),
    }
}

fn read_only(req: &Request, body: impl FnOnce() -> Value) -> Response {
    match req.method.as_str() {
        "GET" | "HEAD" => Response::json(200, &body()),
        _ => method_not_allowed("GET, HEAD"),
    }
}

fn media_type(header: Option<&str>) -> String {
    header
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

fn accepts_json(req: &Request) -> bool {
    let Some(accept) = req.header("accept") else {
        return true;
    };
    accept.split(',').any(|item| {
        let kind = item
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        matches!(
            kind.as_str(),
            "*/*" | "application/*" | YANG_DATA | "application/json" | YANG_PATCH
        )
    })
}

fn parse_json(req: &Request) -> Result<Value, ApiError> {
    if req.body.is_empty() {
        return Err(malformed("request body required"));
    }
    serde_json::from_slice(&req.body).map_err(|_| malformed("request body is not valid JSON"))
}

// ------------------------------------------------------------------------------------------
// Resource paths
// ------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Seg {
    name: String,
    keys: Vec<String>,
}

impl Seg {
    fn prefix(&self) -> Option<&str> {
        split_name(&self.name).0
    }
}

fn split_name(name: &str) -> (Option<&str>, &str) {
    match name.split_once(':') {
        Some((prefix, local)) => (Some(prefix), local),
        None => (None, name),
    }
}

/// Two member names designate the same node when the local names are equal and the module
/// prefixes do not contradict each other.
fn names_match(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let (prefix_left, local_left) = split_name(left);
    let (prefix_right, local_right) = split_name(right);
    local_left == local_right
        && (prefix_left.is_none() || prefix_right.is_none() || prefix_left == prefix_right)
}

fn find_member(map: &Map<String, Value>, name: &str) -> Option<String> {
    if map.contains_key(name) {
        return Some(name.to_owned());
    }
    map.keys().find(|key| names_match(key, name)).cloned()
}

fn parse_segments(raw: &str) -> Result<Vec<Seg>, ApiError> {
    let mut out = Vec::new();
    for part in raw.split('/').filter(|p| !p.is_empty()) {
        let (name_raw, keys_raw) = match part.split_once('=') {
            Some((name, keys)) => (name, Some(keys)),
            None => (part, None),
        };
        let bad = || invalid("invalid percent-encoding in the resource path");
        let name = percent_decode(name_raw).ok_or_else(bad)?;
        if name.is_empty() {
            return Err(invalid("empty path segment"));
        }
        let keys = match keys_raw {
            Some(list) => list
                .split(',')
                .map(|key| percent_decode(key).ok_or_else(bad))
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        out.push(Seg { name, keys });
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum Step {
    Key(String),
    Index(usize),
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// A list entry matches its keys when every key equals a scalar member of the entry.
fn entry_matches(entry: &Value, keys: &[String]) -> bool {
    let Value::Object(map) = entry else {
        return false;
    };
    keys.iter().all(|key| {
        map.values()
            .any(|value| scalar_text(value).as_deref() == Some(key.as_str()))
    })
}

fn resolve(root: &Value, segs: &[Seg]) -> Option<Vec<Step>> {
    let mut current = root;
    let mut steps = Vec::new();
    for seg in segs {
        let Value::Object(map) = current else {
            return None;
        };
        let key = find_member(map, &seg.name)?;
        let child = map.get(&key)?;
        steps.push(Step::Key(key));
        if seg.keys.is_empty() {
            current = child;
        } else {
            let Value::Array(items) = child else {
                return None;
            };
            let index = items
                .iter()
                .position(|entry| entry_matches(entry, &seg.keys))?;
            steps.push(Step::Index(index));
            current = items.get(index)?;
        }
    }
    Some(steps)
}

fn follow<'a>(root: &'a Value, steps: &[Step]) -> Option<&'a Value> {
    let mut current = root;
    for step in steps {
        current = match (step, current) {
            (Step::Key(key), Value::Object(map)) => map.get(key)?,
            (Step::Index(index), Value::Array(items)) => items.get(*index)?,
            _ => return None,
        };
    }
    Some(current)
}

fn follow_mut<'a>(root: &'a mut Value, steps: &[Step]) -> Option<&'a mut Value> {
    let mut current = root;
    for step in steps {
        current = match (step, current) {
            (Step::Key(key), Value::Object(map)) => map.get_mut(key)?,
            (Step::Index(index), Value::Array(items)) => items.get_mut(*index)?,
            _ => return None,
        };
    }
    Some(current)
}

/// Module that owns the resource: the prefix of the first segment, else of the body member.
fn owner_module(segs: &[Seg], body_key: &str) -> Option<String> {
    segs.first()
        .and_then(|seg| seg.prefix())
        .or_else(|| {
            if segs.len() <= 1 {
                split_name(body_key).0
            } else {
                None
            }
        })
        .map(str::to_owned)
}

/// Key under which a nested node is stored: unprefixed unless it belongs to another module.
fn nested_key(name: &str, module: Option<&str>) -> String {
    let (prefix, local) = split_name(name);
    match prefix {
        Some(prefix) if Some(prefix) != module => name.to_owned(),
        _ => local.to_owned(),
    }
}

/// Removes the redundant module prefix of the members of `value` (RFC 7951).
fn normalize(value: Value, module: Option<&str>) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, child)| (nested_key(&key, module), normalize(child, module)))
                .collect(),
        ),
        Value::Array(items) => {
            Value::Array(items.into_iter().map(|c| normalize(c, module)).collect())
        }
        other => other,
    }
}

fn single_member(body: Value) -> Result<(String, Value), ApiError> {
    let Value::Object(map) = body else {
        return Err(invalid("the body must be a JSON object"));
    };
    if map.len() != 1 {
        return Err(invalid("the body must hold exactly one member"));
    }
    map.into_iter()
        .next()
        .ok_or_else(|| invalid("the body must hold exactly one member"))
}

fn check_reserved(key: &str) -> Result<(), ApiError> {
    if key.starts_with(RESERVED_PREFIX) {
        Err(invalid("reserved member name"))
    } else {
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------
// Data store operations
// ------------------------------------------------------------------------------------------

enum Written {
    Created,
    Replaced,
}

fn put_member(
    tree: &mut Value,
    segs: &[Seg],
    body_key: &str,
    value: Value,
) -> Result<Written, ApiError> {
    let Some((last, parents)) = segs.split_last() else {
        return Err(not_allowed("the datastore resource cannot be replaced"));
    };
    if !names_match(body_key, &last.name) {
        return Err(invalid(
            "the body member does not match the target resource",
        ));
    }
    check_reserved(body_key)?;
    let module = owner_module(segs, body_key);
    let value = normalize(value, module.as_deref());
    let parent_steps = resolve(tree, parents).ok_or_else(|| missing("parent resource missing"))?;
    let parent =
        follow_mut(tree, &parent_steps).ok_or_else(|| missing("parent resource missing"))?;
    let Value::Object(map) = parent else {
        return Err(invalid("the parent resource is not a container"));
    };
    let existing = find_member(map, &last.name);
    let new_key = if parents.is_empty() {
        body_key.to_owned()
    } else {
        nested_key(&last.name, module.as_deref())
    };
    let key = existing.unwrap_or(new_key);
    if last.keys.is_empty() {
        let replaced = map.insert(key, value).is_some();
        return Ok(if replaced {
            Written::Replaced
        } else {
            Written::Created
        });
    }
    let entry = match value {
        Value::Array(mut items) if items.len() == 1 => items.pop(),
        _ => None,
    }
    .filter(|entry| entry_matches(entry, &last.keys))
    .ok_or_else(|| invalid("the body must hold one list entry matching the keys"))?;
    let Value::Array(items) = map.entry(key).or_insert_with(|| Value::Array(Vec::new())) else {
        return Err(invalid("the target is not a list"));
    };
    match items
        .iter()
        .position(|candidate| entry_matches(candidate, &last.keys))
    {
        Some(index) => {
            if let Some(slot) = items.get_mut(index) {
                *slot = entry;
            }
            Ok(Written::Replaced)
        }
        None => {
            items.push(entry);
            Ok(Written::Created)
        }
    }
}

/// Creates a child of the target resource; returns the key of the new node.
fn post_member(
    tree: &mut Value,
    segs: &[Seg],
    body_key: &str,
    value: Value,
) -> Result<String, ApiError> {
    check_reserved(body_key)?;
    let steps = resolve(tree, segs).ok_or_else(|| missing("target resource missing"))?;
    let target = follow_mut(tree, &steps).ok_or_else(|| missing("target resource missing"))?;
    let Value::Object(map) = target else {
        return Err(invalid("the target resource is not a container"));
    };
    if find_member(map, body_key).is_some() {
        return Err(exists("the resource already exists"));
    }
    let module = owner_module(segs, body_key);
    let key = if segs.is_empty() {
        body_key.to_owned()
    } else {
        nested_key(body_key, module.as_deref())
    };
    map.insert(key.clone(), normalize(value, module.as_deref()));
    Ok(key)
}

fn merge_values(target: &mut Value, new: Value) {
    match (target, new) {
        (Value::Object(old), Value::Object(update)) => {
            for (key, child) in update {
                match find_member(old, &key).and_then(|k| old.get_mut(&k)) {
                    Some(existing) => merge_values(existing, child),
                    None => {
                        old.insert(key, child);
                    }
                }
            }
        }
        (slot, other) => *slot = other,
    }
}

fn merge_member(
    tree: &mut Value,
    segs: &[Seg],
    body_key: &str,
    value: Value,
) -> Result<(), ApiError> {
    let Some(last) = segs.last() else {
        return Err(invalid("a merge needs a target resource"));
    };
    if !names_match(body_key, &last.name) {
        return Err(invalid(
            "the body member does not match the target resource",
        ));
    }
    let module = owner_module(segs, body_key);
    let steps = resolve(tree, segs).ok_or_else(|| missing("target resource missing"))?;
    let target = follow_mut(tree, &steps).ok_or_else(|| missing("target resource missing"))?;
    let mut new = normalize(value, module.as_deref());
    if matches!(steps.last(), Some(Step::Index(_))) {
        new = match new {
            Value::Array(mut items) if items.len() == 1 => items.pop().unwrap_or(Value::Null),
            _ => return Err(invalid("the body must hold one list entry")),
        };
    }
    merge_values(target, new);
    Ok(())
}

fn merge_root(tree: &mut Value, body: Value) -> Result<(), ApiError> {
    let Value::Object(mut members) = body else {
        return Err(invalid("the body must be a JSON object"));
    };
    if members.len() == 1
        && let Some(Value::Object(inner)) = members.remove("ietf-restconf:data")
    {
        members = inner;
    }
    let Value::Object(root) = tree else {
        return Err(invalid("the datastore is not a container"));
    };
    for (key, child) in members {
        check_reserved(&key)?;
        let module = split_name(&key).0.map(str::to_owned);
        let child = normalize(child, module.as_deref());
        match find_member(root, &key).and_then(|k| root.get_mut(&k)) {
            Some(existing) => merge_values(existing, child),
            None => {
                root.insert(key, child);
            }
        }
    }
    Ok(())
}

fn delete_at(tree: &mut Value, segs: &[Seg]) -> Result<(), ApiError> {
    if segs.is_empty() {
        return Err(not_allowed("the datastore resource cannot be deleted"));
    }
    let steps = resolve(tree, segs).ok_or_else(|| missing("no such resource"))?;
    let Some((last, parents)) = steps.split_last() else {
        return Err(missing("no such resource"));
    };
    let parent = follow_mut(tree, parents).ok_or_else(|| missing("no such resource"))?;
    match (last, parent) {
        (Step::Key(key), Value::Object(map)) => {
            map.remove(key);
        }
        (Step::Index(index), Value::Array(items)) if *index < items.len() => {
            items.remove(*index);
        }
        _ => return Err(missing("no such resource")),
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------
// GET
// ------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Content {
    All,
    Config,
    NonConfig,
}

enum Selector {
    All,
    Fields(BTreeMap<String, Selector>),
}

fn parse_field_list(chars: &[char], pos: &mut usize) -> Option<BTreeMap<String, Selector>> {
    let mut map = BTreeMap::new();
    loop {
        parse_field_path(chars, pos, &mut map)?;
        if chars.get(*pos) == Some(&';') {
            *pos += 1;
        } else {
            return Some(map);
        }
    }
}

fn parse_field_path(
    chars: &[char],
    pos: &mut usize,
    map: &mut BTreeMap<String, Selector>,
) -> Option<()> {
    let start = *pos;
    while chars
        .get(*pos)
        .is_some_and(|c| !matches!(c, ';' | '/' | '(' | ')'))
    {
        *pos += 1;
    }
    let name: String = chars.get(start..*pos)?.iter().collect();
    if name.is_empty() {
        return None;
    }
    let selector = match chars.get(*pos) {
        Some('/') => {
            *pos += 1;
            let mut inner = BTreeMap::new();
            parse_field_path(chars, pos, &mut inner)?;
            Selector::Fields(inner)
        }
        Some('(') => {
            *pos += 1;
            let inner = parse_field_list(chars, pos)?;
            if chars.get(*pos) != Some(&')') {
                return None;
            }
            *pos += 1;
            Selector::Fields(inner)
        }
        _ => Selector::All,
    };
    match (map.get_mut(&name), selector) {
        (Some(Selector::Fields(old)), Selector::Fields(new)) => old.extend(new),
        (_, selector) => {
            map.insert(name, selector);
        }
    }
    Some(())
}

fn apply_fields(value: &Value, selection: &BTreeMap<String, Selector>) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, child) in map {
                let chosen = selection
                    .iter()
                    .find(|(name, _)| names_match(key, name))
                    .map(|(_, selector)| selector);
                match chosen {
                    Some(Selector::All) => {
                        out.insert(key.clone(), child.clone());
                    }
                    Some(Selector::Fields(inner)) => {
                        out.insert(key.clone(), apply_fields(child, inner));
                    }
                    None => {}
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|i| apply_fields(i, selection)).collect())
        }
        other => other.clone(),
    }
}

fn limit_depth(value: &Value, depth: usize) -> Value {
    match value {
        Value::Object(map) => {
            if depth <= 1 {
                Value::Object(Map::new())
            } else {
                Value::Object(
                    map.iter()
                        .map(|(k, v)| (k.clone(), limit_depth(v, depth - 1)))
                        .collect(),
                )
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(|v| limit_depth(v, depth)).collect()),
        other => other.clone(),
    }
}

fn yang_library(modules: &[String], revision: u64) -> Value {
    let mut names: Vec<&str> = vec!["ietf-yang-library"];
    for module in modules {
        if module != "ietf-yang-library" {
            names.push(module);
        }
    }
    let list: Vec<Value> = names
        .iter()
        .map(|name| {
            if *name == "ietf-yang-library" {
                json!({ "name": name, "revision": "2019-01-04",
                        "namespace": "urn:ietf:params:xml:ns:yang:ietf-yang-library" })
            } else {
                json!({ "name": name, "namespace": format!("urn:nos-sim:{name}") })
            }
        })
        .collect();
    json!({ "ietf-yang-library:yang-library": {
        "content-id": revision.to_string(),
        "module-set": [{ "name": "nos-sim", "module": list }],
        "schema": [{ "name": "nos-sim-schema", "module-set": ["nos-sim"] }],
        "datastore": [{ "name": "ietf-datastores:running", "schema": "nos-sim-schema" }],
    } })
}

fn is_yang_library(segs: &[Seg]) -> bool {
    segs.first().is_some_and(|seg| {
        seg.name == "ietf-yang-library:yang-library"
            || (seg.name == "yang-library" && seg.prefix().is_none())
    })
}

fn data_get(
    ctx: &Ctx,
    state: &State,
    req: &Request,
    segs: &[Seg],
    params: &[(String, String)],
) -> Result<Response, ApiError> {
    let mut content = Content::All;
    let mut depth: Option<usize> = None;
    let mut fields = None;
    for (key, value) in params {
        match key.as_str() {
            "content" => {
                content = match value.as_str() {
                    "all" => Content::All,
                    "config" => Content::Config,
                    "nonconfig" => Content::NonConfig,
                    _ => return Err(invalid("content must be config, nonconfig or all")),
                };
            }
            "depth" => {
                depth = match value.as_str() {
                    "unbounded" => None,
                    other => Some(
                        other
                            .parse::<usize>()
                            .ok()
                            .filter(|d| (1..=65_535).contains(d))
                            .ok_or_else(|| invalid("depth must be 1..65535 or unbounded"))?,
                    ),
                };
            }
            "fields" => {
                let chars: Vec<char> = value.chars().collect();
                let mut pos = 0;
                fields = Some(
                    parse_field_list(&chars, &mut pos)
                        .filter(|_| pos == chars.len())
                        .ok_or_else(|| invalid("malformed fields expression"))?,
                );
            }
            _ => {}
        }
    }
    if !accepts_json(req) {
        return Err(ApiError::new(
            406,
            "protocol",
            "invalid-value",
            "only YANG data JSON is available",
        ));
    }

    let settings = &ctx.settings;
    let library;
    let use_library = is_yang_library(segs) && resolve(&state.data, segs).is_none();
    let tree: &Value = if use_library {
        library = yang_library(&settings.modules, state.revision);
        &library
    } else {
        &state.data
    };

    let (name, mut value) = if segs.is_empty() {
        let Value::Object(map) = tree else {
            return Err(invalid("the datastore is not a container"));
        };
        let selected: Map<String, Value> = map
            .iter()
            .filter(|(key, _)| class_allows(settings, key, content))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        ("ietf-restconf:data".to_owned(), Value::Object(selected))
    } else {
        let steps = resolve(tree, segs).ok_or_else(|| missing("no such resource"))?;
        let Some(Step::Key(top)) = steps.first() else {
            return Err(missing("no such resource"));
        };
        if !use_library && !class_allows(settings, top, content) {
            return Err(missing("no such resource for the requested content"));
        }
        let node = follow(tree, &steps).ok_or_else(|| missing("no such resource"))?;
        let module = split_name(top).0;
        let (key, wrap) = match steps.as_slice() {
            [.., Step::Key(key)] => (key.as_str(), false),
            [.., Step::Key(key), Step::Index(_)] => (key.as_str(), true),
            _ => return Err(missing("no such resource")),
        };
        let name = match (split_name(key).0, module) {
            (None, Some(module)) => format!("{module}:{key}"),
            _ => key.to_owned(),
        };
        let value = if wrap {
            Value::Array(vec![node.clone()])
        } else {
            node.clone()
        };
        (name, value)
    };

    if let Some(selection) = &fields {
        value = apply_fields(&value, selection);
    }
    if let Some(limit) = depth {
        value = limit_depth(&value, limit);
    }
    let etag = state.etag();
    if req
        .header("if-none-match")
        .is_some_and(|candidate| candidate.split(',').any(|c| c.trim() == etag))
    {
        return Ok(Response::empty(304).with("ETag", etag));
    }
    let mut body = Map::new();
    body.insert(name, value);
    Ok(Response::json(200, &Value::Object(body)).with("ETag", etag))
}

fn class_allows(settings: &Settings, key: &str, content: Content) -> bool {
    match content {
        Content::All => true,
        Content::Config => !settings.is_nonconfig(key),
        Content::NonConfig => settings.is_nonconfig(key),
    }
}

// ------------------------------------------------------------------------------------------
// Writes
// ------------------------------------------------------------------------------------------

fn precondition(state: &State, req: &Request) -> Result<(), ApiError> {
    let Some(header) = req.header("if-match") else {
        return Ok(());
    };
    let current = state.etag();
    if header
        .split(',')
        .map(str::trim)
        .any(|candidate| candidate == "*" || candidate.trim_start_matches("W/") == current)
    {
        Ok(())
    } else {
        Err(ApiError::new(
            412,
            "protocol",
            "operation-failed",
            "the resource changed since the ETag was issued",
        ))
    }
}

fn data_write(
    ctx: &Ctx,
    state: &mut State,
    req: &Request,
    segs: &[Seg],
    raw_rest: &str,
) -> Result<Response, ApiError> {
    let method = req.method.as_str();
    let location_base = format!(
        "{}/data{}",
        ctx.settings.root_path,
        raw_rest.trim_end_matches('/')
    );
    if method == "DELETE" {
        precondition(state, req)?;
        delete_at(&mut state.data, segs)?;
        state.revision += 1;
        return Ok(Response::empty(204).with("ETag", state.etag()));
    }
    let content_type = media_type(req.header("content-type"));
    if method == "PATCH" && content_type == YANG_PATCH {
        if !ctx.settings.yang_patch {
            return Err(unsupported_media("YANG patch is not enabled"));
        }
        let body = parse_json(req)?;
        precondition(state, req)?;
        return Ok(yang_patch(state, segs, &body));
    }
    if content_type != YANG_DATA {
        return Err(unsupported_media(
            "the media type must be application/yang-data+json",
        ));
    }
    let body = parse_json(req)?;
    precondition(state, req)?;
    match method {
        "PUT" => {
            let (key, value) = single_member(body)?;
            let written = put_member(&mut state.data, segs, &key, value)?;
            state.revision += 1;
            Ok(match written {
                Written::Created => Response::empty(201).with("Location", location_base),
                Written::Replaced => Response::empty(204),
            }
            .with("ETag", state.etag()))
        }
        "POST" => {
            let (key, value) = single_member(body)?;
            let stored = post_member(&mut state.data, segs, &key, value)?;
            state.revision += 1;
            Ok(Response::empty(201)
                .with("Location", format!("{location_base}/{stored}"))
                .with("ETag", state.etag()))
        }
        "PATCH" => {
            if segs.is_empty() {
                merge_root(&mut state.data, body)?;
            } else {
                let (key, value) = single_member(body)?;
                merge_member(&mut state.data, segs, &key, value)?;
            }
            state.revision += 1;
            Ok(Response::empty(204).with("ETag", state.etag()))
        }
        _ => Err(not_allowed("method not allowed on this resource")),
    }
}

fn apply_edit(work: &mut Value, base: &[Seg], edit: &Map<String, Value>) -> Result<(), ApiError> {
    let operation = edit
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("edit without operation"))?;
    let target = edit.get("target").and_then(Value::as_str).unwrap_or("/");
    let mut segs = base.to_vec();
    segs.extend(parse_segments(target)?);
    if segs.is_empty() {
        return Err(invalid("an edit needs a target resource"));
    }
    let present = resolve(work, &segs).is_some();
    match operation {
        "create" | "merge" | "replace" => {
            let value = edit
                .get("value")
                .cloned()
                .ok_or_else(|| invalid("edit without value"))?;
            let (key, value) = single_member(value)?;
            match (operation, present) {
                ("create", true) => Err(exists("the resource already exists")),
                ("replace", false) => Err(missing("the resource to replace is missing")),
                ("merge", true) => merge_member(work, &segs, &key, value),
                _ => put_member(work, &segs, &key, value).map(|_| ()),
            }
        }
        "delete" => delete_at(work, &segs),
        "remove" => {
            if present {
                delete_at(work, &segs)
            } else {
                Ok(())
            }
        }
        _ => Err(ApiError::new(
            501,
            "protocol",
            "operation-not-supported",
            "unsupported edit operation",
        )),
    }
}

fn yang_patch(state: &mut State, base: &[Seg], body: &Value) -> Response {
    let Some(patch) = body
        .get("ietf-yang-patch:yang-patch")
        .and_then(Value::as_object)
    else {
        return invalid("missing ietf-yang-patch:yang-patch").into_response();
    };
    let Some(edits) = patch.get("edit").and_then(Value::as_array) else {
        return invalid("the patch has no edit list").into_response();
    };
    let patch_id = patch
        .get("patch-id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut work = state.data.clone();
    for edit in edits {
        let edit_id = edit
            .get("edit-id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let outcome = match edit.as_object() {
            Some(map) => apply_edit(&mut work, base, map),
            None => Err(invalid("an edit must be an object")),
        };
        if let Err(error) = outcome {
            let body = json!({ "ietf-yang-patch:yang-patch-status": {
                "patch-id": patch_id,
                "edit-status": { "edit": [{
                    "edit-id": edit_id,
                    "errors": { "error": [error.entry()] },
                }] },
            } });
            return Response::json(error.status, &body);
        }
    }
    state.data = work;
    state.revision += 1;
    let body = json!({ "ietf-yang-patch:yang-patch-status": {
        "patch-id": patch_id,
        "ok": [null],
    } });
    Response::json(200, &body).with("ETag", state.etag())
}

// ------------------------------------------------------------------------------------------
// Data and operations resources
// ------------------------------------------------------------------------------------------

const DATA_METHODS: &str = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS";

fn handle_data(ctx: &Ctx, req: &Request, raw_rest: &str, query: &str) -> Response {
    let segs = match parse_segments(raw_rest) {
        Ok(segs) => segs,
        Err(error) => return error.into_response(),
    };
    let params = parse_query(query);
    let result = match req.method.as_str() {
        "OPTIONS" => {
            let mut accepted = YANG_DATA.to_owned();
            if ctx.settings.yang_patch {
                accepted.push_str(", ");
                accepted.push_str(YANG_PATCH);
            }
            Ok(Response::empty(200)
                .with("Allow", DATA_METHODS)
                .with("Accept-Patch", accepted))
        }
        "GET" | "HEAD" => {
            let state = ctx.lock();
            data_get(ctx, &state, req, &segs, &params)
        }
        "PUT" | "POST" | "PATCH" | "DELETE" => {
            let mut state = ctx.lock();
            data_write(ctx, &mut state, req, &segs, raw_rest)
        }
        _ => Ok(method_not_allowed(DATA_METHODS)),
    };
    result.unwrap_or_else(ApiError::into_response)
}

fn handle_operations(ctx: &Ctx, req: &Request, raw_rest: &str) -> Response {
    let segs = match parse_segments(raw_rest) {
        Ok(segs) => segs,
        Err(error) => return error.into_response(),
    };
    let settings = &ctx.settings;
    match (req.method.as_str(), segs.as_slice()) {
        ("OPTIONS", _) => Response::empty(200).with("Allow", "GET, HEAD, POST, OPTIONS"),
        ("GET" | "HEAD", []) => {
            let operations: Map<String, Value> = settings
                .rpcs
                .keys()
                .map(|name| (name.clone(), json!([null])))
                .collect();
            Response::json(
                200,
                &json!({ "ietf-restconf:operations": Value::Object(operations) }),
            )
        }
        ("POST", [seg]) => run_operation(settings, req, &seg.name),
        ("POST" | "GET" | "HEAD", _) => missing("no such operation").into_response(),
        _ => method_not_allowed("GET, HEAD, POST, OPTIONS"),
    }
}

fn run_operation(settings: &Settings, req: &Request, name: &str) -> Response {
    let outcome = (|| -> Result<Response, ApiError> {
        if !req.body.is_empty() {
            if media_type(req.header("content-type")) != YANG_DATA {
                return Err(unsupported_media(
                    "the media type must be application/yang-data+json",
                ));
            }
            let input = parse_json(req)?;
            let Value::Object(members) = &input else {
                return Err(invalid("the operation input must be a JSON object"));
            };
            if members.keys().any(|key| split_name(key).1 != "input") {
                return Err(invalid("the operation input member must be named input"));
            }
        }
        match settings.rpcs.get(name) {
            None => Err(missing("no such operation")),
            Some(None) => Ok(Response::empty(204)),
            Some(Some(output)) => Ok(Response::json(200, output)),
        }
    })();
    outcome.unwrap_or_else(ApiError::into_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decoder_handles_padding() {
        assert_eq!(
            base64_decode("dXNlcjpwdw==").as_deref(),
            Some(&b"user:pw"[..])
        );
        assert_eq!(
            base64_decode("dXNlcjpwdzE=").as_deref(),
            Some(&b"user:pw1"[..])
        );
        assert!(base64_decode("not base64!").is_none());
    }

    #[test]
    fn constant_time_comparison_checks_length_and_content() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn fields_expression_selects_nested_members() {
        let chars: Vec<char> = "a(b;c/d);e".chars().collect();
        let mut pos = 0;
        let selection = parse_field_list(&chars, &mut pos);
        assert!(selection.is_some());
        assert_eq!(pos, chars.len());
        let value = json!({ "a": { "b": 1, "c": { "d": 2, "x": 3 }, "z": 4 }, "e": 5, "f": 6 });
        if let Some(selection) = selection {
            assert_eq!(
                apply_fields(&value, &selection),
                json!({ "a": { "b": 1, "c": { "d": 2 } }, "e": 5 })
            );
        }
    }

    #[test]
    fn depth_limit_cuts_containers() {
        let value = json!({ "a": { "b": { "c": 1 }, "leaf": 2 } });
        assert_eq!(limit_depth(&value, 1), json!({}));
        assert_eq!(limit_depth(&value, 2), json!({ "a": {} }));
        assert_eq!(
            limit_depth(&value, 3),
            json!({ "a": { "b": {}, "leaf": 2 } })
        );
    }

    #[test]
    fn member_names_match_across_prefixes() {
        assert!(names_match("m:leaf", "leaf"));
        assert!(names_match("leaf", "m:leaf"));
        assert!(!names_match("m:leaf", "n:leaf"));
        assert!(!names_match("m:leaf", "other"));
    }
}
