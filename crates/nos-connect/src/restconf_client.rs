//! RESTCONF client (RFC 8040 / RFC 8072 YANG-Patch / RFC 8650 SSE) over HTTPS/TLS.
//!
//! WP1101 contract (section 9); the full implementation is delivered in WP1120.
//!
//! No silent TLS redefinition is allowed: every TLS connection requires a CA
//! PEM certificate or a pinned SHA-256 fingerprint ([`RestconfTls`]). Optimistic conflict
//! handling (`ETag`, HTTP `412 Precondition Failed` -> [`RestconfError::DeviceConflict`])
//! protects concurrent writes.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json, encode_json_target,
};
use nos_data::diff::{ChangeKind, Difference};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::{DataTree, Position};
use nos_data::validation::Scope;
use nos_yang::context::YangContext;
use nos_yang::schema::{NodeKind, NodeSchema};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::errors::ConnectionError;
use crate::netconf_transport::Secret;

/// Default maximum size of a RESTCONF HTTP body: 16 MiB.
pub const RESTCONF_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default timeout of a RESTCONF request: 30 seconds.
pub const RESTCONF_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Typed error of the RESTCONF client (converted to [`ConnectionError`] by [`RestconfError::into_connection`]).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RestconfError {
    /// Optimistic version conflict (HTTP `412 Precondition Failed` on `If-Match` / `ETag`).
    #[error("RESTCONF ETag conflict on {resource}: expected {expected_etag:?}")]
    DeviceConflict {
        /// Targeted RESTCONF resource.
        resource: String,
        /// ETag sent in `If-Match`, if any.
        expected_etag: Option<String>,
    },

    /// `ietf-restconf:errors` returned by the server.
    #[error("RESTCONF HTTP error {status} ({tag}): {message}")]
    RestconfErrors {
        /// HTTP code returned.
        status: u16,
        /// `error-tag` RFC 8040.
        tag: String,
        /// Sanitized `error-message`.
        message: String,
        /// Optional `error-path`.
        path: Option<String>,
    },

    /// Failure HTTP code without an `ietf-restconf:errors` envelope.
    #[error("unexpected HTTP status {status} for {resource}: {message}")]
    HttpStatus {
        /// HTTP code received.
        status: u16,
        /// Targeted resource.
        resource: String,
        /// Sanitized body or reason.
        message: String,
    },

    /// HTTP 3xx redirect refused by security policy.
    #[error("HTTP redirect {status} refused to {target}")]
    RedirectRefused {
        /// HTTP 3xx code.
        status: u16,
        /// Announced location, sanitized.
        target: String,
    },

    /// Response exceeding the configured limit ([`RESTCONF_MAX_BODY_BYTES`]).
    #[error("RESTCONF response too big (limit {limit} bytes)")]
    MessageTooBig {
        /// Limit in bytes.
        limit: usize,
    },

    /// JSON that is invalid or incompatible with the YANG schema.
    #[error("invalid RESTCONF JSON response: {reason}")]
    InvalidJson {
        /// Precise explanation.
        reason: String,
    },

    /// Configured timeout exceeded for the RESTCONF operation.
    #[error("RESTCONF timeout for {operation} after {duration:?}")]
    TimeoutExceeded {
        /// Operation name (`discover`, `get`, `put`, `patch`, `yang-patch`, `delete`, `rpc`, `sse`).
        operation: String,
        /// Configured timeout.
        duration: Duration,
    },

    /// TLS certificate refused (unknown authority, invalid fingerprint, expired).
    #[error("invalid RESTCONF TLS certificate: {reason}")]
    InvalidCertificate {
        /// Precise explanation.
        reason: String,
    },

    /// HTTP or mTLS authentication refused by the device (`401` / `403`).
    #[error("RESTCONF authentication denied for {host}")]
    AuthenticationDenied {
        /// Host and port.
        host: String,
    },

    /// Network error or connection cut.
    #[error("RESTCONF network error with {host}: {message}")]
    Network {
        /// Host and port.
        host: String,
        /// Sanitized detail.
        message: String,
    },

    /// Operation not yet implemented by this contract skeleton.
    #[error("RESTCONF client not implemented ({operation}): delivered by WP1120")]
    NotSupported {
        /// Operation name.
        operation: String,
    },
}

impl RestconfError {
    /// Converts the RESTCONF error into a generic [`ConnectionError`].
    pub fn into_connection(self, device: &str) -> ConnectionError {
        match self {
            RestconfError::TimeoutExceeded {
                operation,
                duration,
            } => ConnectionError::Operation {
                device: device.to_owned(),
                operation,
                source: Box::new(ConnectionError::TimeoutExceeded {
                    operation: "restconf".to_owned(),
                    duration,
                }),
            },
            RestconfError::InvalidCertificate { reason } => {
                ConnectionError::InvalidCertificate { reason }
            }
            RestconfError::AuthenticationDenied { host } => ConnectionError::AuthenticationDenied {
                host,
                user: String::new(),
            },
            RestconfError::MessageTooBig { limit } => ConnectionError::MessageTooBig { limit },
            RestconfError::Network { host, message } => ConnectionError::Network { host, message },
            other => ConnectionError::UnsupportedTransport {
                transport: format!("restconf: {other}"),
            },
        }
    }
}

/// RESTCONF authentication method.
#[derive(Clone, Default)]
pub enum RestconfAuth {
    /// No application authentication (server TLS or transport mTLS only).
    #[default]
    None,
    /// HTTP Basic (RFC 7617) over mandatory TLS.
    Basic {
        /// User name.
        user: String,
        /// Masked password.
        password: Secret,
    },
    /// Bearer token (RFC 6750) over mandatory TLS.
    Bearer {
        /// Masked token.
        token: Secret,
    },
    /// Mutual authentication with a TLS client certificate.
    MutualTls,
}

impl fmt::Debug for RestconfAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RestconfAuth::None => f.write_str("RestconfAuth::None"),
            RestconfAuth::Basic { user, .. } => f
                .debug_tuple("RestconfAuth::Basic")
                .field(user)
                .field(&"[REDACTED]")
                .finish(),
            RestconfAuth::Bearer { .. } => f
                .debug_tuple("RestconfAuth::Bearer")
                .field(&"[REDACTED]")
                .finish(),
            RestconfAuth::MutualTls => f.write_str("RestconfAuth::MutualTls"),
        }
    }
}

/// Strict TLS configuration of a RESTCONF client (no blind certificate acceptance).
#[derive(Clone)]
pub enum RestconfTls {
    /// Expected PEM certificate authority, with optional client identity (mTLS).
    CaPem {
        /// CA certificate in PEM format.
        ca_pem: Vec<u8>,
        /// PEM client certificate for mTLS.
        client_cert_pem: Option<Vec<u8>>,
        /// PEM client private key for mTLS (masked in `Debug`).
        client_key_pem: Option<Secret>,
    },
    /// Pinning of the hexadecimal SHA-256 fingerprint of the server certificate.
    PinnedSha256 {
        /// Expected hexadecimal SHA-256 fingerprint (64 hex characters or `SHA256:...` format).
        fingerprint_sha256: String,
    },
}

impl fmt::Debug for RestconfTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RestconfTls::CaPem {
                ca_pem,
                client_cert_pem,
                client_key_pem,
            } => f
                .debug_struct("RestconfTls::CaPem")
                .field("ca_pem_len", &ca_pem.len())
                .field("has_client_cert", &client_cert_pem.is_some())
                .field("has_client_key", &client_key_pem.is_some())
                .finish(),
            RestconfTls::PinnedSha256 { fingerprint_sha256 } => f
                .debug_struct("RestconfTls::PinnedSha256")
                .field("fingerprint_sha256", fingerprint_sha256)
                .finish(),
        }
    }
}

/// Connection parameters of a [`RestconfClient`].
#[derive(Debug, Clone)]
pub struct RestconfConfig {
    /// Logical device name (for errors and logs).
    pub device: String,
    /// Base HTTPS URL (`https://host:port`, no credentials and no automatic redirect following).
    pub base_url: String,
    /// Strict TLS policy.
    pub tls: RestconfTls,
    /// Application credentials.
    pub auth: RestconfAuth,
    /// Timeout per HTTP request.
    pub timeout: Duration,
    /// Maximum size of a response body in bytes.
    pub max_body_bytes: usize,
}

/// Mode of the RFC 8040 section 4.8.1 `content` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestconfContentQuery {
    /// Configuration and state (`content=all`).
    All,
    /// Configuration data only (`content=config`).
    Config,
    /// State data only (`content=nonconfig`).
    NonConfig,
}

/// RESTCONF GET query options (RFC 8040 section 4.8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestconfQuery {
    /// `content` parameter.
    pub content: Option<RestconfContentQuery>,
    /// `depth` parameter (`unbounded` if `None`).
    pub depth: Option<u32>,
    /// `fields` parameter.
    pub fields: Option<String>,
}

/// Result of a RESTCONF read with its optional `ETag`.
#[derive(Debug, Clone, PartialEq)]
pub struct RestconfReadResult {
    /// Data tree decoded according to the YANG context.
    pub tree: DataTree,
    /// Value of the `ETag` header, if present.
    pub etag: Option<String>,
}

/// Description of a YANG module from `ietf-yang-library`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YangModuleInfo {
    /// YANG module name.
    pub name: String,
    /// Optional revision (`YYYY-MM-DD`).
    pub revision: Option<String>,
    /// XML/JSON namespace URI.
    pub namespace: Option<String>,
    /// Announced download locations.
    pub location: Vec<String>,
    /// Enabled features.
    pub features: Vec<String>,
}

/// Result of a schema-less RESTCONF read: the JSON body as sent by the server and its `ETag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestconfRawRead {
    /// Response body, checked to be valid JSON (not decoded against any YANG schema).
    pub body: String,
    /// Value of the `ETag` header, if present.
    pub etag: Option<String>,
}

/// RESTCONF SSE event (RFC 8040 section 6 / RFC 8650).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestconfEvent {
    /// SSE identifier (`id:`).
    pub id: Option<String>,
    /// SSE event type (`event:`).
    pub event: Option<String>,
    /// Raw JSON payload of the notification.
    pub data: String,
}

/// Asynchronous RESTCONF client (RFC 8040, RFC 8072 YANG-Patch, RFC 8650 notifications).
///
/// One HTTP request is made for one call, on a fresh TLS connection, without any retry and
/// without following redirections. The whole call (connection, TLS handshake, request and
/// response) is bounded by [`RestconfConfig::timeout`].
#[derive(Clone)]
pub struct RestconfClient {
    config: RestconfConfig,
    root_path: Option<String>,
    endpoint: Arc<Endpoint>,
    connector: TlsConnector,
    credentials: Option<HeaderValue>,
    yang_patch: Arc<Mutex<Option<bool>>>,
}

impl fmt::Debug for RestconfClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestconfClient")
            .field("config", &self.config)
            .field("root_path", &self.root_path)
            .finish_non_exhaustive()
    }
}

// ----------------------------------------------------------------------------------------
// Constants and small helpers
// ----------------------------------------------------------------------------------------

const MEDIA_DATA: &str = "application/yang-data+json";
const MEDIA_PATCH: &str = "application/yang-patch+json";
const MEDIA_EVENTS: &str = "text/event-stream";
const DEFAULT_ROOT: &str = "/restconf";
const HOST_META: &str = "/.well-known/host-meta";
const ERROR_BODY_LIMIT: usize = 64 * 1024;
const ERROR_TEXT_LIMIT: usize = 1024;
const SHORT_TEXT_LIMIT: usize = 256;
const EVENT_CHANNEL: usize = 64;
const PEM_LIMIT: usize = 1024 * 1024;
const USER_AGENT_VALUE: &str = "nos-connect-restconf";

/// Removes control characters (whitespace controls become a space) and bounds the length.
fn sanitize(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .take(max_chars)
        .collect()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encodes everything but the unreserved characters.
fn encode_strict(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Percent-encodes a RESTCONF resource identifier: separators of the grammar are kept, an
/// existing valid escape is kept, everything else is escaped.
fn encode_resource(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        let escape_ok = byte == b'%'
            && bytes.get(i + 1).copied().and_then(hex_digit).is_some()
            && bytes.get(i + 2).copied().and_then(hex_digit).is_some();
        if is_unreserved(byte)
            || escape_ok
            || matches!(
                byte,
                b':' | b'/'
                    | b'='
                    | b','
                    | b';'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
            )
        {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
        i += 1;
    }
    out
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%' {
            let high = bytes.get(i + 1).copied().and_then(hex_digit)?;
            let low = bytes.get(i + 2).copied().and_then(hex_digit)?;
            out.push((high << 4) | low);
            i += 3;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        for i in 0..4 {
            if i <= chunk.len() {
                let index = usize::try_from((n >> (18 - 6 * i)) & 63).unwrap_or(0);
                out.push(char::from(BASE64_TABLE.get(index).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut accumulator: u32 = 0;
    let mut bits = 0_u32;
    for byte in text.bytes() {
        if byte == b'=' || byte.is_ascii_whitespace() {
            continue;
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
            out.push(u8::try_from((accumulator >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// Splits a PEM text into `(label, DER)` blocks. `None` if a block is malformed.
fn pem_blocks(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    if data.len() > PEM_LIMIT {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    let mut blocks = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ")
            && let Some(name) = rest.strip_suffix("-----")
        {
            label = Some(name.to_owned());
            body.clear();
        } else if let Some(rest) = line.strip_prefix("-----END ")
            && rest.strip_suffix("-----").is_some()
        {
            if let Some(name) = label.take() {
                blocks.push((name, base64_decode(&body)?));
            }
        } else if label.is_some() {
            body.push_str(line);
        }
    }
    Some(blocks)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = u8::from(left.len() != right.len());
    for i in 0..left.len().max(right.len()) {
        diff |= left.get(i).copied().unwrap_or(0) ^ right.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

fn parse_fingerprint(text: &str) -> Option<[u8; 32]> {
    let trimmed = text.trim();
    let (body, prefixed) = match trimmed
        .get(..7)
        .filter(|head| head.eq_ignore_ascii_case("sha256:"))
    {
        Some(_) => (trimmed.get(7..)?, true),
        None => (trimmed, false),
    };
    let hex: String = body.chars().filter(|c| *c != ':').collect();
    let bytes: Vec<u8> = if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex.as_bytes()
            .chunks(2)
            .map(|pair| {
                let high = pair.first().copied().and_then(hex_digit)?;
                let low = pair.get(1).copied().and_then(hex_digit)?;
                Some((high << 4) | low)
            })
            .collect::<Option<Vec<u8>>>()?
    } else if prefixed {
        base64_decode(body)?
    } else {
        return None;
    };
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

// ----------------------------------------------------------------------------------------
// TLS
// ----------------------------------------------------------------------------------------

fn invalid_certificate(reason: &str) -> RestconfError {
    RestconfError::InvalidCertificate {
        reason: reason.to_owned(),
    }
}

/// Accepts exactly one server certificate: the one whose SHA-256 digest is pinned.
struct PinnedVerifier {
    expected: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for PinnedVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinnedVerifier")
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = Sha256::digest(end_entity.as_ref());
        if !constant_time_eq(digest.as_slice(), &self.expected) {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        let (_, parsed) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let now_secs = i64::try_from(now.as_secs())
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::Expired))?;
        let validity = parsed.validity();
        if now_secs < validity.not_before.timestamp() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidYet,
            ));
        }
        if now_secs > validity.not_after.timestamp() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn client_identity(
    cert_pem: &[u8],
    key_pem: &Secret,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), RestconfError> {
    let cert_blocks = pem_blocks(cert_pem)
        .ok_or_else(|| invalid_certificate("the client certificate is not valid PEM"))?;
    let chain: Vec<CertificateDer<'static>> = cert_blocks
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if chain.is_empty() {
        return Err(invalid_certificate(
            "no certificate in the client certificate PEM",
        ));
    }
    let key_blocks = pem_blocks(key_pem.expose().as_bytes())
        .ok_or_else(|| invalid_certificate("the client key is not valid PEM"))?;
    let key = key_blocks
        .into_iter()
        .find_map(|(label, der)| match label.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::from(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::from(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::from(PrivateSec1KeyDer::from(der))),
            _ => None,
        })
        .ok_or_else(|| invalid_certificate("no private key in the client key PEM"))?;
    Ok((chain, key))
}

fn build_tls(config: &RestconfConfig) -> Result<Arc<ClientConfig>, RestconfError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid_certificate("no usable TLS protocol version"))?;
    let finished = match &config.tls {
        RestconfTls::CaPem {
            ca_pem,
            client_cert_pem,
            client_key_pem,
        } => {
            let blocks = pem_blocks(ca_pem)
                .ok_or_else(|| invalid_certificate("the authority is not valid PEM"))?;
            let mut roots = RootCertStore::empty();
            let mut added = 0_usize;
            for (label, der) in blocks {
                if label == "CERTIFICATE" {
                    roots
                        .add(CertificateDer::from(der))
                        .map_err(|_| invalid_certificate("the authority certificate is invalid"))?;
                    added += 1;
                }
            }
            if added == 0 {
                return Err(invalid_certificate("no authority certificate was given"));
            }
            let with_roots = builder.with_root_certificates(roots);
            match (client_cert_pem, client_key_pem) {
                (Some(cert), Some(key)) => {
                    let (chain, key) = client_identity(cert, key)?;
                    with_roots
                        .with_client_auth_cert(chain, key)
                        .map_err(|_| invalid_certificate("the client identity is not usable"))?
                }
                (None, None) => with_roots.with_no_client_auth(),
                _ => {
                    return Err(invalid_certificate(
                        "the client certificate and its key must be given together",
                    ));
                }
            }
        }
        RestconfTls::PinnedSha256 { fingerprint_sha256 } => {
            let expected = parse_fingerprint(fingerprint_sha256)
                .ok_or_else(|| invalid_certificate("the pinned fingerprint is malformed"))?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                    expected,
                    algorithms: provider.signature_verification_algorithms,
                }))
                .with_no_client_auth()
        }
    };
    Ok(Arc::new(finished))
}

fn certificate_reason(error: &CertificateError) -> String {
    match error {
        CertificateError::ApplicationVerificationFailure => {
            "the server certificate does not match the pinned fingerprint".to_owned()
        }
        CertificateError::UnknownIssuer => {
            "the server certificate was issued by an unknown authority".to_owned()
        }
        CertificateError::Expired => "the server certificate has expired".to_owned(),
        CertificateError::NotValidYet => "the server certificate is not valid yet".to_owned(),
        CertificateError::NotValidForName => {
            "the server certificate is not valid for this host".to_owned()
        }
        other => sanitize(
            &format!("the server certificate was refused ({other:?})"),
            200,
        ),
    }
}

// ----------------------------------------------------------------------------------------
// Endpoint
// ----------------------------------------------------------------------------------------

struct Endpoint {
    host: String,
    port: u16,
    /// `host:port`, for errors.
    label: String,
    /// Value of the `Host` header.
    host_header: String,
    server_name: ServerName<'static>,
}

fn parse_base_url(url: &str) -> Result<Endpoint, &'static str> {
    let rest = match url.get(..8) {
        Some(head) if head.eq_ignore_ascii_case("https://") => url.get(8..).unwrap_or(""),
        _ => return Err("base_url must be an https URL (TLS is mandatory)"),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if !(tail.is_empty() || tail == "/") {
        return Err("base_url must not carry a path, a query or a fragment");
    }
    if authority.is_empty() || authority.contains('@') {
        return Err("base_url must hold a host and no credentials");
    }
    let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let (address, after) = inner.split_once(']').ok_or("malformed IPv6 host")?;
        match after {
            "" => (address, None),
            _ => (
                address,
                Some(after.strip_prefix(':').ok_or("malformed host")?),
            ),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port_text {
        None => 443,
        Some(text) => text
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or("malformed port")?,
    };
    let bracketed = authority.starts_with('[');
    let server_name = if bracketed {
        let address: Ipv6Addr = host.parse().map_err(|_| "malformed IPv6 host")?;
        ServerName::IpAddress(IpAddr::V6(address).into())
    } else {
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err("malformed host");
        }
        ServerName::try_from(host.to_owned()).map_err(|_| "malformed host")?
    };
    let shown_host = if bracketed {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    Ok(Endpoint {
        host: host.to_owned(),
        port,
        label: format!("{shown_host}:{port}"),
        host_header: if port == 443 {
            shown_host
        } else {
            format!("{shown_host}:{port}")
        },
        server_name,
    })
}

// ----------------------------------------------------------------------------------------
// HTTP exchange
// ----------------------------------------------------------------------------------------

/// Open HTTP connection: the connection task is stopped when this value is dropped.
struct Conn {
    sender: http1::SendRequest<Full<Bytes>>,
    task: JoinHandle<()>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Call<'a> {
    operation: &'static str,
    method: Method,
    target: String,
    resource: &'a str,
    accept: &'static str,
    content_type: Option<&'static str>,
    body: Option<Vec<u8>>,
    if_match: Option<&'a str>,
}

struct Reply {
    etag: Option<String>,
    accept_patch: Option<String>,
    body: Vec<u8>,
}

enum ReadFailure {
    TooBig,
    Failed,
}

async fn read_limited(body: &mut Incoming, limit: usize) -> Result<Vec<u8>, ReadFailure> {
    if let Some(upper) = Body::size_hint(body).upper()
        && upper > u64::try_from(limit).unwrap_or(u64::MAX)
    {
        return Err(ReadFailure::TooBig);
    }
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ReadFailure::Failed)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > limit {
                return Err(ReadFailure::TooBig);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn first_error_entry(value: &Value, depth: u8) -> Option<&Value> {
    if depth > 8 {
        return None;
    }
    match value {
        Value::Object(map) => {
            for key in ["ietf-restconf:errors", "errors"] {
                if let Some(entry) = map
                    .get(key)
                    .and_then(|errors| errors.get("error"))
                    .and_then(Value::as_array)
                    .and_then(|list| list.first())
                {
                    return Some(entry);
                }
            }
            map.values()
                .find_map(|child| first_error_entry(child, depth + 1))
        }
        Value::Array(items) => items
            .iter()
            .find_map(|child| first_error_entry(child, depth + 1)),
        _ => None,
    }
}

/// Typed error of an HTTP failure status (other than 401, 403, 412).
fn error_from_reply(status: u16, resource: &str, body: &[u8]) -> RestconfError {
    let resource = sanitize(resource, SHORT_TEXT_LIMIT);
    let entry = serde_json::from_slice::<Value>(body).ok();
    let entry = entry.as_ref().and_then(|value| first_error_entry(value, 0));
    match entry {
        Some(entry) => {
            let text = |key: &str, max: usize| {
                entry
                    .get(key)
                    .and_then(Value::as_str)
                    .map(|raw| sanitize(raw, max))
            };
            let tag = text("error-tag", 128).unwrap_or_default();
            let message = text("error-message", ERROR_TEXT_LIMIT).unwrap_or_default();
            // `operation-failed` is the catch-all tag: it says nothing more than the status.
            if tag.is_empty() || tag == "operation-failed" {
                RestconfError::HttpStatus {
                    status,
                    resource,
                    message: message.chars().take(SHORT_TEXT_LIMIT).collect(),
                }
            } else {
                RestconfError::RestconfErrors {
                    status,
                    tag,
                    message,
                    path: text("error-path", 512),
                }
            }
        }
        None => RestconfError::HttpStatus {
            status,
            resource,
            message: sanitize(&String::from_utf8_lossy(body), SHORT_TEXT_LIMIT),
        },
    }
}

fn is_missing(error: &RestconfError) -> bool {
    matches!(
        error,
        RestconfError::HttpStatus { status: 404, .. }
            | RestconfError::RestconfErrors { status: 404, .. }
    )
}

fn invalid_input(reason: &str) -> RestconfError {
    RestconfError::InvalidJson {
        reason: sanitize(reason, SHORT_TEXT_LIMIT),
    }
}

impl RestconfClient {
    /// Sets up the client and checks the URL and TLS invariants. No network access is made.
    ///
    /// The base URL must be `https://host[:port]`, without credentials, path or query.
    /// The TLS policy must hold a CA certificate or a well-formed pinned fingerprint; there is
    /// no way to accept an unverified certificate.
    pub async fn connect(config: RestconfConfig) -> Result<Self, RestconfError> {
        let endpoint =
            parse_base_url(&config.base_url).map_err(|reason| RestconfError::Network {
                host: sanitize(&config.device, SHORT_TEXT_LIMIT),
                message: reason.to_owned(),
            })?;
        if config.timeout.is_zero() || config.max_body_bytes == 0 {
            return Err(RestconfError::Network {
                host: endpoint.label,
                message: "the timeout and the body limit must be positive".to_owned(),
            });
        }
        let tls = build_tls(&config)?;
        if matches!(config.auth, RestconfAuth::MutualTls)
            && !matches!(
                &config.tls,
                RestconfTls::CaPem {
                    client_cert_pem: Some(_),
                    ..
                }
            )
        {
            return Err(invalid_certificate(
                "mutual TLS needs a client certificate and its key",
            ));
        }
        let credentials = Self::credentials_header(&config.auth, &endpoint.label)?;
        Ok(RestconfClient {
            config,
            root_path: None,
            endpoint: Arc::new(endpoint),
            connector: TlsConnector::from(tls),
            credentials,
            yang_patch: Arc::new(Mutex::new(None)),
        })
    }

    fn credentials_header(
        auth: &RestconfAuth,
        host: &str,
    ) -> Result<Option<HeaderValue>, RestconfError> {
        let denied = || RestconfError::AuthenticationDenied {
            host: host.to_owned(),
        };
        let text = match auth {
            RestconfAuth::None | RestconfAuth::MutualTls => return Ok(None),
            RestconfAuth::Basic { user, password } => {
                if user.contains(':') {
                    return Err(denied());
                }
                format!(
                    "Basic {}",
                    base64_encode(format!("{user}:{}", password.expose()).as_bytes())
                )
            }
            RestconfAuth::Bearer { token } => format!("Bearer {}", token.expose()),
        };
        let mut value = HeaderValue::from_str(&text).map_err(|_| denied())?;
        value.set_sensitive(true);
        Ok(Some(value))
    }

    /// Returns the client configuration (without exposing secrets).
    pub fn config(&self) -> &RestconfConfig {
        &self.config
    }

    /// Returns the root discovered through `/.well-known/host-meta`, if already resolved.
    pub fn root_path(&self) -> Option<&str> {
        self.root_path.as_deref()
    }

    fn network(&self, message: &str) -> RestconfError {
        RestconfError::Network {
            host: self.endpoint.label.clone(),
            message: message.to_owned(),
        }
    }

    fn timeout_error(&self, operation: &str) -> RestconfError {
        RestconfError::TimeoutExceeded {
            operation: operation.to_owned(),
            duration: self.config.timeout,
        }
    }

    fn tls_error(&self, error: &std::io::Error) -> RestconfError {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::InvalidCertificate(cause)) => RestconfError::InvalidCertificate {
                reason: certificate_reason(cause),
            },
            Some(rustls::Error::NoCertificatesPresented) => {
                invalid_certificate("the server presented no certificate")
            }
            _ => self.network(&format!("TLS handshake failed ({})", error.kind())),
        }
    }

    fn root(&self) -> &str {
        self.root_path.as_deref().unwrap_or(DEFAULT_ROOT)
    }

    /// Request target of a data resource (`{root}/data/{resource}?{query}`).
    fn data_target(
        &self,
        resource: &str,
        query: &[(&str, String)],
    ) -> Result<String, RestconfError> {
        let relative = resource.trim_start_matches('/');
        if relative
            .split('/')
            .any(|segment| segment == ".." || segment == ".")
        {
            return Err(invalid_input("invalid resource path"));
        }
        let mut target = format!("{}/data", self.root());
        let encoded = encode_resource(relative);
        if !encoded.is_empty() {
            target.push('/');
            target.push_str(&encoded);
        }
        if !query.is_empty() {
            let pairs: Vec<String> = query
                .iter()
                .map(|(key, value)| format!("{}={}", encode_strict(key), encode_strict(value)))
                .collect();
            target.push('?');
            target.push_str(&pairs.join("&"));
        }
        Ok(target)
    }

    async fn open(&self) -> Result<Conn, RestconfError> {
        let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
            .await
            .map_err(|e| self.network(&format!("connection failed ({})", e.kind())))?;
        let _ = tcp.set_nodelay(true);
        let tls = self
            .connector
            .connect(self.endpoint.server_name.clone(), tcp)
            .await
            .map_err(|e| self.tls_error(&e))?;
        let (sender, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .map_err(|_| self.network("HTTP handshake failed"))?;
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Conn { sender, task })
    }

    fn build_request(&self, call: &Call<'_>) -> Result<Request<Full<Bytes>>, RestconfError> {
        let bad = || self.network("invalid request");
        let mut builder = Request::builder()
            .method(call.method.clone())
            .uri(call.target.as_str())
            .header(
                header::HOST,
                HeaderValue::from_str(&self.endpoint.host_header).map_err(|_| bad())?,
            )
            .header(header::ACCEPT, call.accept)
            .header(header::USER_AGENT, USER_AGENT_VALUE)
            .header(header::CONNECTION, "close");
        if let Some(value) = &self.credentials {
            builder = builder.header(header::AUTHORIZATION, value.clone());
        }
        if let Some(tag) = call.if_match {
            builder = builder.header(
                header::IF_MATCH,
                HeaderValue::from_str(tag).map_err(|_| self.network("invalid If-Match value"))?,
            );
        }
        if let Some(media) = call.content_type {
            builder = builder.header(header::CONTENT_TYPE, media);
        }
        let body = call.body.clone().unwrap_or_default();
        builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| bad())
    }

    /// Opens a connection, sends the request and returns the head of the response.
    /// Redirections are refused here.
    async fn head(
        &self,
        call: &Call<'_>,
    ) -> Result<(Conn, hyper::http::response::Parts, Incoming), RestconfError> {
        if let Some(body) = &call.body
            && body.len() > self.config.max_body_bytes
        {
            return Err(RestconfError::MessageTooBig {
                limit: self.config.max_body_bytes,
            });
        }
        let request = self.build_request(call)?;
        let mut conn = self.open().await?;
        let response = conn
            .sender
            .send_request(request)
            .await
            .map_err(|_| self.network("the connection was closed before a response arrived"))?;
        let (parts, body) = response.into_parts();
        tracing::debug!(
            device = %self.config.device,
            method = %call.method,
            status = parts.status.as_u16(),
            "RESTCONF response head"
        );
        let status = parts.status.as_u16();
        if (300..400).contains(&status) && status != 304 {
            let target = parts
                .headers
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(|raw| sanitize(raw, SHORT_TEXT_LIMIT))
                .unwrap_or_default();
            return Err(RestconfError::RedirectRefused { status, target });
        }
        Ok((conn, parts, body))
    }

    /// Reads the body, then maps the status to a typed error or to a [`Reply`].
    async fn finish(
        &self,
        call: &Call<'_>,
        parts: &hyper::http::response::Parts,
        mut body: Incoming,
    ) -> Result<Reply, RestconfError> {
        let status = parts.status.as_u16();
        let failing = status >= 400;
        let limit = if failing {
            self.config.max_body_bytes.min(ERROR_BODY_LIMIT)
        } else {
            self.config.max_body_bytes
        };
        let body = match read_limited(&mut body, limit).await {
            Ok(bytes) => bytes,
            Err(ReadFailure::TooBig) if failing => Vec::new(),
            Err(ReadFailure::TooBig) => {
                return Err(RestconfError::MessageTooBig {
                    limit: self.config.max_body_bytes,
                });
            }
            Err(ReadFailure::Failed) => {
                return Err(self.network("the response was cut"));
            }
        };
        match status {
            401 | 403 => Err(RestconfError::AuthenticationDenied {
                host: self.endpoint.label.clone(),
            }),
            412 => Err(RestconfError::DeviceConflict {
                resource: sanitize(call.resource, SHORT_TEXT_LIMIT),
                expected_etag: call.if_match.map(|tag| sanitize(tag, SHORT_TEXT_LIMIT)),
            }),
            200..=299 => {
                let text = |name: header::HeaderName| {
                    parts
                        .headers
                        .get(name)
                        .and_then(|value| value.to_str().ok())
                        .map(|raw| sanitize(raw, SHORT_TEXT_LIMIT))
                };
                Ok(Reply {
                    etag: text(header::ETAG),
                    accept_patch: text(header::HeaderName::from_static("accept-patch")),
                    body,
                })
            }
            _ => Err(error_from_reply(status, call.resource, &body)),
        }
    }

    /// One bounded request/response exchange.
    async fn send(&self, call: &Call<'_>) -> Result<Reply, RestconfError> {
        let exchange = async {
            let (_conn, parts, body) = self.head(call).await?;
            self.finish(call, &parts, body).await
        };
        match tokio::time::timeout(self.config.timeout, exchange).await {
            Ok(outcome) => outcome,
            Err(_) => Err(self.timeout_error(call.operation)),
        }
    }

    fn data_call<'a>(
        operation: &'static str,
        method: Method,
        target: String,
        resource: &'a str,
    ) -> Call<'a> {
        Call {
            operation,
            method,
            target,
            resource,
            accept: MEDIA_DATA,
            content_type: None,
            body: None,
            if_match: None,
        }
    }

    // ------------------------------------------------------------------------------------
    // Discovery
    // ------------------------------------------------------------------------------------

    /// Discovers the RESTCONF root through `GET /.well-known/host-meta` (RFC 8040 section 3.1).
    ///
    /// When the document is missing (404), the default root `/restconf` is used.
    pub async fn discover_root(&mut self) -> Result<String, RestconfError> {
        let mut call = Self::data_call(
            "discover",
            Method::GET,
            HOST_META.to_owned(),
            "/.well-known/host-meta",
        );
        call.accept = "application/xrd+xml";
        let root = match self.send(&call).await {
            Ok(reply) => {
                let text = String::from_utf8_lossy(&reply.body);
                self.root_from_host_meta(&text)?
            }
            Err(error) if is_missing(&error) => DEFAULT_ROOT.to_owned(),
            Err(error) => return Err(error),
        };
        self.root_path = Some(root.clone());
        Ok(root)
    }

    /// Sets the RESTCONF root path explicitly (for example `/restconf`), instead of discovering it.
    ///
    /// The root must be an absolute path without query, fragment, space or `..` segment.
    pub fn set_root(&mut self, root: &str) -> Result<(), RestconfError> {
        let trimmed = root.trim_end_matches('/');
        if trimmed.is_empty()
            || !trimmed.starts_with('/')
            || trimmed.starts_with("//")
            || trimmed.chars().any(|c| c.is_control() || c == ' ')
            || trimmed.contains(['?', '#'])
            || trimmed.split('/').any(|segment| segment == "..")
        {
            return Err(invalid_input("invalid RESTCONF root"));
        }
        self.root_path = Some(trimmed.to_owned());
        Ok(())
    }

    fn root_from_host_meta(&self, document: &str) -> Result<String, RestconfError> {
        let href = document
            .split('<')
            .filter(|chunk| {
                chunk
                    .get(..4)
                    .is_some_and(|name| name.eq_ignore_ascii_case("link"))
            })
            .filter_map(|chunk| chunk.split('>').next())
            .find(|tag| xml_attribute(tag, "rel").as_deref() == Some("restconf"))
            .and_then(|tag| xml_attribute(tag, "href"))
            .ok_or_else(|| invalid_input("host-meta holds no restconf link"))?;
        let path = if href.starts_with('/') {
            href
        } else {
            let rest = href
                .strip_prefix("https://")
                .ok_or_else(|| invalid_input("host-meta link is not an https URL"))?;
            let slash = rest.find('/').unwrap_or(rest.len());
            let (authority, path) = rest.split_at(slash);
            let same = authority.eq_ignore_ascii_case(&self.endpoint.host_header)
                || (self.endpoint.port == 443
                    && authority.eq_ignore_ascii_case(&format!("{}:443", self.endpoint.host)));
            if !same {
                return Err(invalid_input("host-meta link points to another host"));
            }
            path.to_owned()
        };
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty()
            || !trimmed.starts_with('/')
            || trimmed.starts_with("//")
            || trimmed.chars().any(|c| c.is_control() || c == ' ')
            || trimmed.contains(['?', '#'])
            || trimmed.split('/').any(|segment| segment == "..")
        {
            return Err(invalid_input("host-meta holds an invalid root"));
        }
        Ok(trimmed.to_owned())
    }

    // ------------------------------------------------------------------------------------
    // Reading
    // ------------------------------------------------------------------------------------

    /// Reads configuration data (`content=config` unless the query says otherwise) at `path`
    /// and decodes it with `ctx`.
    ///
    /// `path` is a RESTCONF data resource identifier relative to `{+restconf}/data/`, without a
    /// leading slash (`example-sys:system`, `example-sys:system/user=alice`). An empty path
    /// reads the whole datastore.
    pub async fn get_config(
        &self,
        ctx: &Arc<YangContext>,
        path: &str,
        query: RestconfQuery,
    ) -> Result<RestconfReadResult, RestconfError> {
        self.read(
            ctx,
            path,
            query,
            RestconfContentQuery::Config,
            Scope::Config,
        )
        .await
    }

    /// Reads state data (`content=nonconfig` unless the query says otherwise) at `path` and
    /// decodes it with `ctx`.
    pub async fn get_state(
        &self,
        ctx: &Arc<YangContext>,
        path: &str,
        query: RestconfQuery,
    ) -> Result<RestconfReadResult, RestconfError> {
        self.read(
            ctx,
            path,
            query,
            RestconfContentQuery::NonConfig,
            Scope::All,
        )
        .await
    }

    /// Reads data at `path` without any YANG schema (`content=config` unless the query says
    /// otherwise) and returns the JSON body as received, with the `ETag`.
    ///
    /// `path` is a RESTCONF data resource identifier relative to `{+restconf}/data/`; an empty
    /// path reads the whole datastore. The body must be valid JSON and respects the configured
    /// size limit.
    pub async fn get_raw(
        &self,
        path: &str,
        query: RestconfQuery,
    ) -> Result<RestconfRawRead, RestconfError> {
        let content = match query.content.unwrap_or(RestconfContentQuery::Config) {
            RestconfContentQuery::All => "all",
            RestconfContentQuery::Config => "config",
            RestconfContentQuery::NonConfig => "nonconfig",
        };
        let mut params: Vec<(&str, String)> = vec![("content", content.to_owned())];
        if let Some(depth) = query.depth {
            params.push(("depth", depth.to_string()));
        }
        if let Some(fields) = &query.fields {
            params.push(("fields", fields.clone()));
        }
        let target = self.data_target(path, &params)?;
        let call = Self::data_call("get", Method::GET, target, path);
        let reply = self.send(&call).await?;
        if reply.body.is_empty() {
            return Err(invalid_input("the response has no body"));
        }
        serde_json::from_slice::<Value>(&reply.body)
            .map_err(|_| invalid_input("the response is not valid JSON"))?;
        let body = String::from_utf8(reply.body)
            .map_err(|_| invalid_input("the response is not valid UTF-8"))?;
        Ok(RestconfRawRead {
            body,
            etag: reply.etag,
        })
    }

    async fn read(
        &self,
        ctx: &Arc<YangContext>,
        path: &str,
        query: RestconfQuery,
        default_content: RestconfContentQuery,
        scope: Scope,
    ) -> Result<RestconfReadResult, RestconfError> {
        let content = match query.content.unwrap_or(default_content) {
            RestconfContentQuery::All => "all",
            RestconfContentQuery::Config => "config",
            RestconfContentQuery::NonConfig => "nonconfig",
        };
        let mut params: Vec<(&str, String)> = vec![("content", content.to_owned())];
        if let Some(depth) = query.depth {
            params.push(("depth", depth.to_string()));
        }
        if let Some(fields) = &query.fields {
            params.push(("fields", fields.clone()));
        }
        let target = self.data_target(path, &params)?;
        let context = if path.trim_matches('/').is_empty() {
            JsonDecodingContext::Data
        } else {
            JsonDecodingContext::Resource(resource_to_path(ctx, path)?)
        };
        let call = Self::data_call("get", Method::GET, target, path);
        let reply = self.send(&call).await?;
        if reply.body.is_empty() {
            return Err(invalid_input("the response has no body"));
        }
        let options = JsonDecodingOptions {
            scope,
            max_size: self.config.max_body_bytes,
            ..JsonDecodingOptions::default()
        };
        let tree = decoder_json(ctx, &reply.body, &context, &options)
            .map_err(|e| invalid_input(&e.to_string()))?;
        Ok(RestconfReadResult {
            tree,
            etag: reply.etag,
        })
    }

    // ------------------------------------------------------------------------------------
    // Writing
    // ------------------------------------------------------------------------------------

    async fn write(
        &self,
        operation: &'static str,
        method: Method,
        path: &str,
        media: &'static str,
        body: &str,
        if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        let target = self.data_target(path, &[])?;
        let mut call = Self::data_call(operation, method, target, path);
        call.content_type = Some(media);
        call.body = Some(body.as_bytes().to_vec());
        call.if_match = if_match;
        Ok(self.send(&call).await?.etag)
    }

    /// Replaces a resource (`PUT`), with an optional optimistic `If-Match` guard.
    ///
    /// Returns the new `ETag`, if the server sends one.
    pub async fn put(
        &self,
        path: &str,
        json_body: &str,
        if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        self.write("put", Method::PUT, path, MEDIA_DATA, json_body, if_match)
            .await
    }

    /// Creates a child resource or list entry (`POST`) below the parent resource `path`.
    pub async fn post(&self, path: &str, json_body: &str) -> Result<Option<String>, RestconfError> {
        self.write("post", Method::POST, path, MEDIA_DATA, json_body, None)
            .await
    }

    /// Applies a merge patch (`PATCH`, RFC 8040 plain patch).
    pub async fn patch(
        &self,
        path: &str,
        json_body: &str,
        if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        self.write(
            "patch",
            Method::PATCH,
            path,
            MEDIA_DATA,
            json_body,
            if_match,
        )
        .await
    }

    /// Applies an atomic YANG Patch (`PATCH`, media type `application/yang-patch+json`, RFC 8072).
    pub async fn yang_patch(
        &self,
        path: &str,
        patch_json: &str,
        if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        self.write(
            "yang-patch",
            Method::PATCH,
            path,
            MEDIA_PATCH,
            patch_json,
            if_match,
        )
        .await
    }

    /// Deletes a resource (`DELETE`), with an optional `If-Match` guard.
    pub async fn delete(&self, path: &str, if_match: Option<&str>) -> Result<(), RestconfError> {
        self.delete_with_etag(path, if_match).await.map(|_| ())
    }

    /// Deletes a resource (`DELETE`), returning any updated `ETag` sent by the server.
    pub async fn delete_with_etag(
        &self,
        path: &str,
        if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        let target = self.data_target(path, &[])?;
        let mut call = Self::data_call("delete", Method::DELETE, target, path);
        call.if_match = if_match;
        Ok(self.send(&call).await?.etag)
    }

    async fn refresh_root_etag(&self) -> Option<String> {
        self.get_raw(
            "",
            RestconfQuery {
                content: Some(RestconfContentQuery::Config),
                depth: Some(1),
                fields: None,
            },
        )
        .await
        .ok()
        .and_then(|r| r.etag)
    }

    /// Translates a [`Difference`] into a YANG Patch (RFC 8072) when the server announces it and
    /// several edits are needed, or into a sequence of single requests otherwise.
    ///
    /// The requests are ordered deterministically, whatever the order of the changes: deletions
    /// first (deepest first), then creations (shallowest first), then value changes. Entries of
    /// lists `ordered-by user` that only move are refused with `NotSupported` before anything is
    /// sent.
    ///
    /// `if_match` guards the first request; the following ones are guarded with the `ETag`
    /// returned by the previous response (re-reading the root `ETag` or preserving the active
    /// guard when an intermediate `204 No Content` omits the `ETag` header). Without YANG Patch,
    /// a failure in the middle of the sequence leaves the earlier edits applied. Returns the last
    /// `ETag` received.
    pub async fn apply_diff(
        &self,
        _ctx: &YangContext,
        diff: &Difference,
        if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        let edits = self.plan_edits(diff)?;
        if edits.is_empty() {
            return Ok(if_match.map(str::to_owned));
        }
        if edits.len() > 1 && self.supports_yang_patch().await {
            let patch = yang_patch_document(&edits)?;
            return self.yang_patch("", &patch, if_match).await;
        }
        let guarded = if_match.is_some();
        let mut etag = if_match.map(str::to_owned);
        let mut last = None;
        for edit in &edits {
            let mut new_etag = self.send_edit(edit, etag.as_deref()).await?;
            if guarded && new_etag.is_none() {
                new_etag = self.refresh_root_etag().await;
            }
            if guarded {
                etag = new_etag.clone().or(etag);
                last = etag.clone();
            } else {
                etag = None;
                last = new_etag;
            }
        }
        Ok(last)
    }

    /// Tells whether the server announces `application/yang-patch+json` in `Accept-Patch`
    /// (answer cached per client; `false` when the probe fails).
    pub async fn supports_yang_patch(&self) -> bool {
        let cached = self.yang_patch.lock().ok().and_then(|guard| *guard);
        if let Some(known) = cached {
            return known;
        }
        let Ok(target) = self.data_target("", &[]) else {
            return false;
        };
        let call = Self::data_call("discover", Method::OPTIONS, target, "");
        let Ok(reply) = self.send(&call).await else {
            return false;
        };
        let supported = reply
            .accept_patch
            .is_some_and(|value| value.to_ascii_lowercase().contains(MEDIA_PATCH));
        if let Ok(mut guard) = self.yang_patch.lock() {
            *guard = Some(supported);
        }
        supported
    }

    async fn send_edit(
        &self,
        edit: &Edit,
        if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some((insert, point)) = &edit.insert {
            params.push(("insert", insert.clone()));
            if let Some(point) = point {
                params.push(("point", format!("{}/data/{point}", self.root())));
            }
        }
        let target = self.data_target(&edit.resource, &params)?;
        let (operation, method) = match edit.operation {
            EditOperation::Delete => ("delete", Method::DELETE),
            EditOperation::Create => ("put", Method::PUT),
            EditOperation::Merge => ("patch", Method::PATCH),
        };
        let mut call = Self::data_call(operation, method, target, &edit.resource);
        if let Some(body) = &edit.body {
            call.content_type = Some(MEDIA_DATA);
            call.body = Some(body.as_bytes().to_vec());
        }
        call.if_match = if_match;
        Ok(self.send(&call).await?.etag)
    }

    fn plan_edits(&self, diff: &Difference) -> Result<Vec<Edit>, RestconfError> {
        let schema = diff.schema();
        let mut edits = Vec::new();
        for change in diff.changes() {
            let resource = resource_of(&change.path);
            let depth = change.path.depth();
            let edit = match &change.kind {
                ChangeKind::Deleted { .. } => Edit {
                    operation: EditOperation::Delete,
                    resource,
                    body: None,
                    insert: None,
                    depth,
                },
                ChangeKind::Created { content, position } => {
                    let mut tree = DataTree::new(Arc::clone(schema));
                    tree.graft(&change.path, content.clone())
                        .map_err(|e| invalid_input(&e.to_string()))?;
                    let body =
                        encode_json_target(&tree, &change.path, &JsonEncodingOptions::default())
                            .map_err(|e| invalid_input(&e.to_string()))?;
                    Edit {
                        operation: EditOperation::Create,
                        resource,
                        body: Some(body),
                        insert: insertion_of(&change.path, position.as_ref()),
                        depth,
                    }
                }
                ChangeKind::ModifiedValue { after, .. } => {
                    let mut tree = DataTree::new(Arc::clone(schema));
                    tree.define_leaf(&change.path, after.clone())
                        .map_err(|e| invalid_input(&e.to_string()))?;
                    let body =
                        encode_json_target(&tree, &change.path, &JsonEncodingOptions::default())
                            .map_err(|e| invalid_input(&e.to_string()))?;
                    Edit {
                        operation: EditOperation::Merge,
                        resource,
                        body: Some(body),
                        insert: None,
                        depth,
                    }
                }
                ChangeKind::Moved { .. } => {
                    return Err(RestconfError::NotSupported {
                        operation: "apply_diff: moving an entry of an ordered-by-user list"
                            .to_owned(),
                    });
                }
            };
            edits.push(edit);
        }
        edits.sort_by(|a, b| {
            let rank = |edit: &Edit| match edit.operation {
                EditOperation::Delete => 0_u8,
                EditOperation::Create => 1,
                EditOperation::Merge => 2,
            };
            rank(a).cmp(&rank(b)).then_with(|| {
                if a.operation == EditOperation::Delete {
                    b.depth.cmp(&a.depth)
                } else {
                    a.depth.cmp(&b.depth)
                }
                .then_with(|| a.resource.cmp(&b.resource))
            })
        });
        Ok(edits)
    }

    // ------------------------------------------------------------------------------------
    // Operations, YANG library
    // ------------------------------------------------------------------------------------

    /// Invokes a RESTCONF RPC operation (`POST {+restconf}/operations/<module>:<operation>`).
    ///
    /// `operation_path` is `module:operation`. Returns the JSON output body, or `None` when the
    /// server answers without content.
    pub async fn invoke_rpc(
        &self,
        operation_path: &str,
        input_json: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        let name = operation_path.trim_start_matches('/');
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'))
        {
            return Err(invalid_input("invalid operation name"));
        }
        let target = format!("{}/operations/{name}", self.root());
        let mut call = Self::data_call("rpc", Method::POST, target, name);
        if let Some(input) = input_json {
            call.content_type = Some(MEDIA_DATA);
            call.body = Some(input.as_bytes().to_vec());
        }
        let reply = self.send(&call).await?;
        if reply.body.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice::<Value>(&reply.body)
            .map_err(|_| invalid_input("the operation output is not valid JSON"))?;
        String::from_utf8(reply.body)
            .map(Some)
            .map_err(|_| invalid_input("the operation output is not valid UTF-8"))
    }

    /// Fetches the list of modules exposed through `ietf-yang-library` (RFC 8525, then the
    /// older RFC 7895 `modules-state` when the first is missing).
    pub async fn yang_library(&self) -> Result<Vec<YangModuleInfo>, RestconfError> {
        let mut last_error = None;
        for resource in [
            "ietf-yang-library:yang-library",
            "ietf-yang-library:modules-state",
        ] {
            let target = self.data_target(resource, &[])?;
            let call = Self::data_call("get", Method::GET, target, resource);
            match self.send(&call).await {
                Ok(reply) => {
                    let value: Value = serde_json::from_slice(&reply.body)
                        .map_err(|_| invalid_input("the YANG library is not valid JSON"))?;
                    return Ok(modules_of(&value));
                }
                Err(error) if is_missing(&error) => last_error = Some(error),
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or_else(|| invalid_input("no YANG library")))
    }

    // ------------------------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------------------------

    /// Subscribes to a Server-Sent Events stream (`GET <stream_path>`, `Accept: text/event-stream`).
    ///
    /// `stream_path` is the absolute path of the stream (`/streams/NETCONF/JSON`). The
    /// subscription is checked before this function returns; afterwards events arrive on the
    /// channel. A transport failure is delivered as one last `Err` item, then the channel
    /// closes; the channel also closes when the server ends the stream or when the receiver is
    /// dropped. The timeout bounds the opening of the stream, not its lifetime.
    pub async fn subscribe_events(
        &self,
        stream_path: &str,
    ) -> Result<mpsc::Receiver<Result<RestconfEvent, RestconfError>>, RestconfError> {
        if !stream_path.starts_with('/')
            || stream_path.starts_with("//")
            || stream_path.split(['/', '?']).any(|s| s == "..")
        {
            return Err(invalid_input("invalid stream path"));
        }
        let (path_part, query_part) = match stream_path.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (stream_path, None),
        };
        let mut target = encode_resource(path_part);
        if let Some(query) = query_part {
            target.push('?');
            target.push_str(&encode_resource(query).replace('/', "%2F"));
        }
        let mut call = Self::data_call("sse", Method::GET, target, stream_path);
        call.accept = MEDIA_EVENTS;
        let opening = async {
            let (conn, parts, body) = self.head(&call).await?;
            if parts.status.is_success() {
                Ok((conn, body))
            } else {
                // Maps the failure status to its typed error.
                match self.finish(&call, &parts, body).await {
                    Err(error) => Err(error),
                    Ok(_) => Err(self.network("unexpected stream response")),
                }
            }
        };
        let (conn, body) = match tokio::time::timeout(self.config.timeout, opening).await {
            Ok(outcome) => outcome?,
            Err(_) => return Err(self.timeout_error("sse")),
        };
        let (sender, receiver) = mpsc::channel(EVENT_CHANNEL);
        let host = self.endpoint.label.clone();
        let limit = self.config.max_body_bytes;
        tokio::spawn(pump_events(conn, body, sender, limit, host));
        Ok(receiver)
    }
}

async fn pump_events(
    conn: Conn,
    mut body: Incoming,
    sender: mpsc::Sender<Result<RestconfEvent, RestconfError>>,
    limit: usize,
    host: String,
) {
    let mut parser = SseParser::new(limit);
    loop {
        let frame = tokio::select! {
            () = sender.closed() => break,
            frame = body.frame() => frame,
        };
        match frame {
            None => break,
            Some(Err(_)) => {
                let _ = sender
                    .send(Err(RestconfError::Network {
                        host: host.clone(),
                        message: "the event stream was cut".to_owned(),
                    }))
                    .await;
                break;
            }
            Some(Ok(frame)) => {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                match parser.push(&data) {
                    Ok(events) => {
                        for event in events {
                            if sender.send(Ok(event)).await.is_err() {
                                drop(conn);
                                return;
                            }
                        }
                    }
                    Err(()) => {
                        let _ = sender
                            .send(Err(RestconfError::MessageTooBig { limit }))
                            .await;
                        break;
                    }
                }
            }
        }
    }
    drop(conn);
}

// ----------------------------------------------------------------------------------------
// Server-Sent Events parser
// ----------------------------------------------------------------------------------------

struct SseParser {
    buffer: Vec<u8>,
    limit: usize,
    id: Option<String>,
    event: Option<String>,
    data: Vec<String>,
    data_size: usize,
}

impl SseParser {
    fn new(limit: usize) -> Self {
        SseParser {
            buffer: Vec::new(),
            limit,
            id: None,
            event: None,
            data: Vec::new(),
            data_size: 0,
        }
    }

    /// Feeds bytes; returns the events completed by them. `Err` when a size limit is exceeded.
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<RestconfEvent>, ()> {
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(end) = self.buffer.iter().position(|b| *b == b'\n') {
            let raw: Vec<u8> = self.buffer.drain(..=end).collect();
            let line = String::from_utf8_lossy(raw.get(..end).unwrap_or(&[]));
            let line = line.strip_suffix('\r').unwrap_or(&line).to_owned();
            if let Some(event) = self.line(&line)? {
                events.push(event);
            }
        }
        if self.buffer.len() > self.limit {
            return Err(());
        }
        Ok(events)
    }

    fn line(&mut self, line: &str) -> Result<Option<RestconfEvent>, ()> {
        if line.is_empty() {
            let id = self.id.take();
            let event = self.event.take();
            let data = std::mem::take(&mut self.data);
            self.data_size = 0;
            if data.is_empty() {
                return Ok(None);
            }
            return Ok(Some(RestconfEvent {
                id,
                event,
                data: data.join("\n"),
            }));
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "data" => {
                self.data_size = self.data_size.saturating_add(value.len());
                if self.data_size > self.limit {
                    return Err(());
                }
                self.data.push(value.to_owned());
            }
            "event" => self.event = Some(sanitize(value, SHORT_TEXT_LIMIT)),
            "id" => self.id = Some(sanitize(value, SHORT_TEXT_LIMIT)),
            _ => {}
        }
        Ok(None)
    }
}

// ----------------------------------------------------------------------------------------
// Paths, edits, documents
// ----------------------------------------------------------------------------------------

fn xml_attribute(tag: &str, name: &str) -> Option<String> {
    let mut rest = tag;
    while let Some(position) = rest.find(name) {
        let before_ok = rest
            .get(..position)
            .and_then(|head| head.chars().last())
            .is_none_or(char::is_whitespace);
        let after = rest.get(position + name.len()..)?;
        let trimmed = after.trim_start();
        if before_ok && let Some(value) = trimmed.strip_prefix('=') {
            let value = value.trim_start();
            let quote = value.chars().next().filter(|q| matches!(q, '\'' | '"'))?;
            let inner = value.get(1..)?;
            let end = inner.find(quote)?;
            return inner.get(..end).map(str::to_owned);
        }
        rest = after;
    }
    None
}

/// RESTCONF resource identifier (relative to the data root) of a data path.
fn resource_of(path: &DataPath) -> String {
    let mut out = String::new();
    let mut module: Option<&str> = None;
    for step in path.steps() {
        if !out.is_empty() {
            out.push('/');
        }
        if let Some(step_module) = step.module.as_deref()
            && module != Some(step_module)
        {
            out.push_str(step_module);
            out.push(':');
            module = Some(step_module);
        }
        out.push_str(&step.name);
        match &step.predicate {
            Predicate::NoneValue => {}
            Predicate::Keys(keys) => {
                let values: Vec<String> =
                    keys.iter().map(|(_, value)| encode_strict(value)).collect();
                out.push('=');
                out.push_str(&values.join(","));
            }
            Predicate::DataValue(value) => {
                out.push('=');
                out.push_str(&encode_strict(value));
            }
        }
    }
    out
}

/// Data path of a RESTCONF resource identifier, resolved against the schema.
fn resource_to_path(ctx: &Arc<YangContext>, resource: &str) -> Result<DataPath, RestconfError> {
    let bad = |reason: &str| invalid_input(&format!("invalid resource path: {reason}"));
    let mut steps = Vec::new();
    let mut module: Option<String> = None;
    let mut current: Option<NodeSchema<'_>> = None;
    for segment in resource.split('/').filter(|s| !s.is_empty()) {
        let (name_part, keys_part) = match segment.split_once('=') {
            Some((name, keys)) => (name, Some(keys)),
            None => (segment, None),
        };
        let name = percent_decode(name_part).ok_or_else(|| bad("bad escape"))?;
        let (prefix, local) = match name.split_once(':') {
            Some((prefix, local)) => (Some(prefix), local),
            None => (None, name.as_str()),
        };
        let module_name = prefix
            .map(str::to_owned)
            .or_else(|| module.clone())
            .ok_or_else(|| bad("the first segment needs a module name"))?;
        let node = match &current {
            None => ctx
                .roots()
                .into_iter()
                .find(|n| n.module() == module_name && n.name() == local),
            Some(parent) => parent.child(Some(&module_name), local),
        }
        .ok_or_else(|| bad("unknown node"))?;
        let values = match keys_part {
            Some(text) => text
                .split(',')
                .map(|value| percent_decode(value).ok_or_else(|| bad("bad escape")))
                .collect::<Result<Vec<String>, RestconfError>>()?,
            None => Vec::new(),
        };
        let predicate = match node.kind() {
            NodeKind::List => {
                let names: Vec<String> = node.keys().iter().map(|k| k.name().to_owned()).collect();
                if names.len() != values.len() {
                    return Err(bad("wrong number of list keys"));
                }
                Predicate::Keys(names.into_iter().zip(values).collect())
            }
            NodeKind::LeavesList => match values.as_slice() {
                [value] => Predicate::DataValue(value.clone()),
                _ => return Err(bad("a leaf-list entry needs one value")),
            },
            _ => {
                if keys_part.is_some() {
                    return Err(bad("unexpected keys"));
                }
                Predicate::NoneValue
            }
        };
        steps.push(Step::new_value(Some(&module_name), local, predicate));
        module = Some(module_name);
        current = Some(node);
    }
    DataPath::from_steps(steps)
        .resolve(ctx)
        .map(|(path, _)| path)
        .map_err(|e| bad(&e.to_string()))
}

/// `insert` and `point` parameters of a created entry of a list `ordered-by user`.
fn insertion_of(path: &DataPath, position: Option<&Position>) -> Option<(String, Option<String>)> {
    let sibling = |predicate: &Predicate| {
        let mut steps = path.steps().to_vec();
        if let Some(last) = steps.last_mut() {
            last.predicate = predicate.clone();
        }
        resource_of(&DataPath::from_steps(steps))
    };
    match position? {
        Position::First => Some(("first".to_owned(), None)),
        Position::Last => None,
        Position::Before(predicate) => Some(("before".to_owned(), Some(sibling(predicate)))),
        Position::After(predicate) => Some(("after".to_owned(), Some(sibling(predicate)))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOperation {
    Delete,
    Create,
    Merge,
}

struct Edit {
    operation: EditOperation,
    /// Resource identifier relative to the data root.
    resource: String,
    /// JSON body (`None` for a deletion).
    body: Option<String>,
    /// `insert` value and optional `point` resource.
    insert: Option<(String, Option<String>)>,
    depth: usize,
}

fn yang_patch_document(edits: &[Edit]) -> Result<String, RestconfError> {
    let mut list = Vec::with_capacity(edits.len());
    for (index, edit) in edits.iter().enumerate() {
        let mut entry = serde_json::Map::new();
        entry.insert("edit-id".to_owned(), Value::String((index + 1).to_string()));
        let operation = match edit.operation {
            EditOperation::Delete => "delete",
            EditOperation::Create => "create",
            EditOperation::Merge => "merge",
        };
        entry.insert("operation".to_owned(), Value::String(operation.to_owned()));
        entry.insert(
            "target".to_owned(),
            Value::String(format!("/{}", edit.resource)),
        );
        if let Some((insert, point)) = &edit.insert {
            entry.insert("where".to_owned(), Value::String(insert.clone()));
            if let Some(point) = point {
                entry.insert("point".to_owned(), Value::String(format!("/{point}")));
            }
        }
        if let Some(body) = &edit.body {
            let value: Value = serde_json::from_str(body)
                .map_err(|_| invalid_input("an edit body is not valid JSON"))?;
            entry.insert("value".to_owned(), value);
        }
        list.push(Value::Object(entry));
    }
    let document = serde_json::json!({
        "ietf-yang-patch:yang-patch": {
            "patch-id": "nos-restconf-patch",
            "edit": list,
        }
    });
    Ok(document.to_string())
}

fn modules_of(value: &Value) -> Vec<YangModuleInfo> {
    let mut entries: Vec<&Value> = Vec::new();
    if let Some(sets) = value
        .get("ietf-yang-library:yang-library")
        .and_then(|library| library.get("module-set"))
        .and_then(Value::as_array)
    {
        for set in sets {
            if let Some(modules) = set.get("module").and_then(Value::as_array) {
                entries.extend(modules.iter());
            }
        }
    }
    if let Some(modules) = value
        .get("ietf-yang-library:modules-state")
        .and_then(|state| state.get("module"))
        .and_then(Value::as_array)
    {
        entries.extend(modules.iter());
    }
    let strings = |entry: &Value, key: &str| -> Vec<String> {
        match entry.get(key) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(|s| sanitize(s, SHORT_TEXT_LIMIT * 4))
                .collect(),
            Some(Value::String(single)) => vec![sanitize(single, SHORT_TEXT_LIMIT * 4)],
            _ => Vec::new(),
        }
    };
    let mut seen: Vec<(String, Option<String>)> = Vec::new();
    let mut out = Vec::new();
    for entry in entries {
        let Some(name) = entry
            .get("name")
            .and_then(Value::as_str)
            .map(|n| sanitize(n, SHORT_TEXT_LIMIT))
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let text = |key: &str| {
            entry
                .get(key)
                .and_then(Value::as_str)
                .map(|s| sanitize(s, SHORT_TEXT_LIMIT * 4))
                .filter(|s| !s.is_empty())
        };
        let revision = text("revision");
        let identity = (name.clone(), revision.clone());
        if seen.contains(&identity) {
            continue;
        }
        seen.push(identity);
        let mut features = strings(entry, "feature");
        if features.is_empty() {
            features = strings(entry, "features");
        }
        out.push(YangModuleInfo {
            name,
            revision,
            namespace: text("namespace"),
            location: strings(entry, "location"),
            features,
        });
    }
    out
}

#[cfg(test)]
mod south_audit_tests {
    use super::*;

    #[test]
    fn south10_pinned_verifier_checks_not_before_and_not_after() {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]);
        assert!(generated.is_ok());
        let Ok(certified) = generated else {
            return;
        };
        let der = certified.cert.der();
        let digest = Sha256::digest(der.as_ref());
        let mut expected = [0u8; 32];
        expected.copy_from_slice(digest.as_slice());

        let parsed_res = x509_parser::parse_x509_certificate(der.as_ref());
        assert!(parsed_res.is_ok());
        let Ok((_, parsed)) = parsed_res else {
            return;
        };
        let not_before = u64::try_from(parsed.validity().not_before.timestamp()).unwrap_or(1);
        let not_after = u64::try_from(parsed.validity().not_after.timestamp()).unwrap_or(2);

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let verifier = PinnedVerifier {
            expected,
            algorithms: provider.signature_verification_algorithms,
        };
        let server_name_res = ServerName::try_from("localhost");
        assert!(server_name_res.is_ok());
        let Ok(server_name) = server_name_res else {
            return;
        };

        // Valid at `not_before` and `not_after`.
        assert!(
            verifier
                .verify_server_cert(
                    der,
                    &[],
                    &server_name,
                    &[],
                    UnixTime::since_unix_epoch(Duration::from_secs(not_before)),
                )
                .is_ok()
        );
        assert!(
            verifier
                .verify_server_cert(
                    der,
                    &[],
                    &server_name,
                    &[],
                    UnixTime::since_unix_epoch(Duration::from_secs(not_after)),
                )
                .is_ok()
        );

        // Rejected before `not_before` (`NotValidYet`).
        let too_early = verifier.verify_server_cert(
            der,
            &[],
            &server_name,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(not_before.saturating_sub(1))),
        );
        assert!(matches!(
            too_early,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidYet
            ))
        ));

        // Rejected after `not_after` (`Expired`).
        let expired = verifier.verify_server_cert(
            der,
            &[],
            &server_name,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(not_after.saturating_add(1))),
        );
        assert!(matches!(
            expired,
            Err(rustls::Error::InvalidCertificate(CertificateError::Expired))
        ));
    }

    #[tokio::test]
    async fn south11_apply_diff_preserves_or_refreshes_etag_when_204_omits_etag() {
        use hyper::Response;
        use hyper::server::conn::http1 as server_http1;
        use hyper::service::service_fn;
        use nos_data::diff::diff;
        use nos_yang::context::{ContextBuilder, FormatSource};
        use tokio_rustls::TlsAcceptor;

        let yang = r#"
            module m {
                yang-version 1.1;
                namespace "urn:test:m";
                prefix m;
                container top {
                    leaf a { type string; }
                    leaf b { type string; }
                }
            }
        "#;
        let builder_res = ContextBuilder::new().add_module_text(yang, FormatSource::Yang);
        assert!(builder_res.is_ok());
        let Ok(builder) = builder_res else {
            return;
        };
        let ctx_res = builder.compile();
        assert!(ctx_res.is_ok());
        let Ok(ctx) = ctx_res else {
            return;
        };
        let ctx = Arc::new(ctx);
        let mut before = DataTree::new(Arc::clone(&ctx));
        let mut after = DataTree::new(Arc::clone(&ctx));
        let pa_res = DataPath::parse("/m:top/a");
        let pb_res = DataPath::parse("/m:top/b");
        assert!(pa_res.is_ok() && pb_res.is_ok());
        let (Ok(pa), Ok(pb)) = (pa_res, pb_res) else {
            return;
        };
        assert!(before.define_text(&pa, "old-a").is_ok());
        assert!(before.define_text(&pb, "old-b").is_ok());
        assert!(after.define_text(&pa, "new-a").is_ok());
        assert!(after.define_text(&pb, "new-b").is_ok());
        let diff_res = diff(&before, &after);
        assert!(diff_res.is_ok());
        let Ok(diff) = diff_res else {
            return;
        };

        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]);
        assert!(generated.is_ok());
        let Ok(certified) = generated else {
            return;
        };
        let cert_der = certified.cert.der().clone();
        let fp_bytes = Sha256::digest(cert_der.as_ref());
        let fp_hex: String = fp_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let srv_cfg_res = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .and_then(|b| {
                b.with_no_client_auth()
                    .with_single_cert(vec![cert_der], key_der)
            });
        assert!(srv_cfg_res.is_ok());
        let Ok(srv_cfg) = srv_cfg_res else {
            return;
        };
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener_res = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        assert!(listener_res.is_ok());
        let Ok(listener) = listener_res else {
            return;
        };
        let addr_res = listener.local_addr();
        assert!(addr_res.is_ok());
        let Ok(addr) = addr_res else {
            return;
        };

        let seen_if_match: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_if_match);
        let rev = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let seen = Arc::clone(&seen_clone);
                let rev = Arc::clone(&rev);
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let _ = server_http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<Incoming>| {
                                let seen = Arc::clone(&seen);
                                let rev = Arc::clone(&rev);
                                async move {
                                    let method = req.method().clone();
                                    let path = req.uri().path().to_owned();
                                    let ifm = req
                                        .headers()
                                        .get(header::IF_MATCH)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned);
                                    let _ = req.into_body().collect().await;
                                    if method == Method::GET && path.ends_with("/.well-known/host-meta") {
                                        let body = "<XRD xmlns='http://docs.oasis-open.org/ns/xri/xrd-1.0'><Link rel='restconf' href='/restconf'/></XRD>";
                                        let mut resp = Response::new(Full::new(Bytes::from(body)));
                                        resp.headers_mut().insert(
                                            header::CONTENT_TYPE,
                                            HeaderValue::from_static("application/xrd+xml"),
                                        );
                                        return Ok::<_, std::convert::Infallible>(resp);
                                    }
                                    if method == Method::OPTIONS {
                                        // No YANG-Patch support -> forces sequential edits!
                                        return Ok(Response::new(Full::new(Bytes::new())));
                                    }
                                    if method == Method::GET && path == "/restconf/data" {
                                        let cur = rev.load(std::sync::atomic::Ordering::SeqCst);
                                        let mut resp =
                                            Response::new(Full::new(Bytes::from_static(b"{}")));
                                        resp.headers_mut().insert(
                                            header::CONTENT_TYPE,
                                            HeaderValue::from_static(MEDIA_DATA),
                                        );
                                        if let Ok(hv) = HeaderValue::from_str(&format!("\"v{cur}\""))
                                        {
                                            resp.headers_mut().insert(header::ETAG, hv);
                                        }
                                        return Ok(resp);
                                    }
                                    if method == Method::PUT || method == Method::PATCH {
                                        if let Ok(mut g) = seen.lock() {
                                            g.push(ifm);
                                        }
                                        rev.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                        // RFC 8040 204 No Content WITHOUT ETag header!
                                        let mut resp = Response::new(Full::new(Bytes::new()));
                                        *resp.status_mut() = hyper::StatusCode::NO_CONTENT;
                                        return Ok(resp);
                                    }
                                    Ok(Response::new(Full::new(Bytes::new())))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let cfg = RestconfConfig {
            device: "r1".to_owned(),
            base_url: format!("https://localhost:{}", addr.port()),
            tls: RestconfTls::PinnedSha256 {
                fingerprint_sha256: fp_hex,
            },
            auth: RestconfAuth::None,
            timeout: Duration::from_secs(5),
            max_body_bytes: RESTCONF_MAX_BODY_BYTES,
        };
        let client_res = RestconfClient::connect(cfg).await;
        assert!(client_res.is_ok());
        if let Ok(client) = client_res {
            let final_etag = client.apply_diff(&ctx, &diff, Some("\"v0\"")).await;
            assert_eq!(final_etag, Ok(Some("\"v2\"".to_owned())));
            let recorded = seen_if_match.lock().map(|g| g.clone()).unwrap_or_default();
            assert_eq!(
                recorded,
                vec![Some("\"v0\"".to_owned()), Some("\"v1\"".to_owned())],
                "second edit must carry refreshed If-Match instead of None"
            );
        }
        server.abort();
    }
}
