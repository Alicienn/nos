//! RESTCONF client (RFC 8040 / RFC 8072 YANG-Patch / RFC 8650 SSE) over HTTPS/TLS.
//!
//! WP1101 contract (section 9); the full implementation is delivered in WP1120.
//!
//! No silent TLS redefinition is allowed: every TLS connection requires a CA
//! PEM certificate or a pinned SHA-256 fingerprint ([`RestconfTls`]). Optimistic conflict
//! handling (`ETag`, HTTP `412 Precondition Failed` -> [`RestconfError::DeviceConflict`])
//! protects concurrent writes.

use std::fmt;
use std::time::Duration;

use nos_data::diff::Difference;
use nos_data::tree::DataTree;
use nos_yang::context::YangContext;
use thiserror::Error;
use tokio::sync::mpsc;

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
        /// Corps ou reason assaini.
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
        /// Limite en octets.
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
        /// Nom d'user.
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
                .debug_struct("RestconfAuth::Basic")
                .field("user", user)
                .field("password", &"[REDACTED]")
                .finish(),
            RestconfAuth::Bearer { .. } => f
                .debug_struct("RestconfAuth::Bearer")
                .field("token", &"[REDACTED]")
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

/// Asynchronous RESTCONF client (WP1101 contract skeleton, implemented by WP1120).
#[derive(Debug, Clone)]
pub struct RestconfClient {
    config: RestconfConfig,
    root_path: Option<String>,
}

impl RestconfClient {
    /// Sets up the configuration of a RESTCONF client and checks the URL and TLS invariants.
    pub async fn connect(config: RestconfConfig) -> Result<Self, RestconfError> {
        let _ = config.device.len();
        Err(RestconfError::NotSupported {
            operation: "connect".to_owned(),
        })
    }

    /// Returns the client configuration (without exposing secrets).
    pub fn config(&self) -> &RestconfConfig {
        &self.config
    }

    /// Returns the root discovered through `/.well-known/host-meta`, if already resolved.
    pub fn root_path(&self) -> Option<&str> {
        self.root_path.as_deref()
    }

    /// Discovers the RESTCONF root through `GET /.well-known/host-meta` (RFC 8040 section 3.1).
    pub async fn discover_root(&mut self) -> Result<String, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "discover_root".to_owned(),
        })
    }

    /// Reads configuration data (`content=config`) at `path` and decodes it with `ctx`.
    pub async fn get_config(
        &self,
        _ctx: &YangContext,
        _path: &str,
        _query: RestconfQuery,
    ) -> Result<RestconfReadResult, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "get_config".to_owned(),
        })
    }

    /// Reads state data (`content=nonconfig`) at `path` and decodes it with `ctx`.
    pub async fn get_state(
        &self,
        _ctx: &YangContext,
        _path: &str,
        _query: RestconfQuery,
    ) -> Result<RestconfReadResult, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "get_state".to_owned(),
        })
    }

    /// Replaces a resource (`PUT`), with an optional optimistic `If-Match` guard.
    pub async fn put(
        &self,
        _path: &str,
        _json_body: &str,
        _if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "put".to_owned(),
        })
    }

    /// Creates a child resource or list entry (`POST`).
    pub async fn post(
        &self,
        _path: &str,
        _json_body: &str,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "post".to_owned(),
        })
    }

    /// Applies a merge patch (`PATCH`, RFC 7396).
    pub async fn patch(
        &self,
        _path: &str,
        _json_body: &str,
        _if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "patch".to_owned(),
        })
    }

    /// Applies an atomic YANG Patch (`PATCH`, media type `application/yang-patch+json`, RFC 8072).
    pub async fn yang_patch(
        &self,
        _path: &str,
        _patch_json: &str,
        _if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "yang_patch".to_owned(),
        })
    }

    /// Deletes a resource (`DELETE`), with an optional `If-Match` guard.
    pub async fn delete(&self, _path: &str, _if_match: Option<&str>) -> Result<(), RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "delete".to_owned(),
        })
    }

    /// Translates a [`Difference`] into a YANG Patch (RFC 8072) or a sequence of atomic requests.
    pub async fn apply_diff(
        &self,
        _ctx: &YangContext,
        _diff: &Difference,
        _if_match: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "apply_diff".to_owned(),
        })
    }

    /// Invokes a RESTCONF RPC operation (`POST {+restconf}/operations/<mod>:<op>`).
    pub async fn invoke_rpc(
        &self,
        _operation_path: &str,
        _input_json: Option<&str>,
    ) -> Result<Option<String>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "invoke_rpc".to_owned(),
        })
    }

    /// Fetches the list of modules exposed through `ietf-yang-library`.
    pub async fn yang_library(&self) -> Result<Vec<YangModuleInfo>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "yang_library".to_owned(),
        })
    }

    /// Subscribes to an SSE notification stream (`GET ...` with `Accept: text/event-stream`).
    pub async fn subscribe_events(
        &self,
        _stream_path: &str,
    ) -> Result<mpsc::Receiver<Result<RestconfEvent, RestconfError>>, RestconfError> {
        Err(RestconfError::NotSupported {
            operation: "subscribe_events".to_owned(),
        })
    }
}
