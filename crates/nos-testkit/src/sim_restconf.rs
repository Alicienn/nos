//! In-memory TLS RESTCONF simulator (independent oracle for `WP1119` / `WP1120`).
//!
//! WP1101 contract (section 9); the full implementation is delivered in WP1119.
//!
//! This module never depends on `nos-connect` or `nos-adapter` (`BRIEF-TECH-13`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;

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

    /// Contract skeleton not yet implemented (delivered by WP1119).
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
#[derive(Debug, Clone)]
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

impl Default for SimRestconfConfig {
    fn default() -> Self {
        Self {
            name: "sim-restconf-1".to_owned(),
            root_path: "/restconf".to_owned(),
            initial_data: Value::Object(serde_json::Map::new()),
            basic_users: BTreeMap::new(),
            bearer_tokens: Vec::new(),
            require_mtls: false,
        }
    }
}

/// Administration handle of a running RESTCONF simulator.
#[derive(Debug)]
pub struct SimRestconfHandle {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    fingerprint: String,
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
        Vec::new()
    }

    /// Changes the server configuration out of band and rotates the current `ETag`.
    pub async fn change_out_of_band(&self, _new_data: Value) -> Result<String, SimulatorError> {
        Err(SimulatorError::NotSupported {
            operation: "change_out_of_band".to_owned(),
        })
    }

    /// Injects a failure that applies to the next request received.
    pub async fn inject(&self, _failure: SimulatedFailure) {}

    /// Cleanly stops the simulated RESTCONF server.
    pub async fn stop(self) {}
}

/// Startup entry point of the RESTCONF simulator (implemented by WP1119).
#[derive(Debug, Default)]
pub struct SimRestconf;

impl SimRestconf {
    /// Starts a TLS RESTCONF simulator listening on `127.0.0.1:0`.
    pub async fn start(_config: SimRestconfConfig) -> Result<SimRestconfHandle, SimulatorError> {
        Err(SimulatorError::NotSupported {
            operation: "SimRestconf::start".to_owned(),
        })
    }
}
