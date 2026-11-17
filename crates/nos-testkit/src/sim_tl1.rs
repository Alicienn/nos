//! In-memory TL1 (GR-831-CORE) simulator over SSH/TCP (oracle for `WP1127`).
//!
//! WP1101 contract (section 9); the full implementation is delivered in WP1127.
//!
//! This module never depends on `nos-connect` or `nos-adapter` (`BRIEF-TECH-13`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;

/// Error produced by the TL1 simulator.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SimulatorError {
    /// Network/SSH listen failure or invalid parameter.
    #[error("TL1 simulator error: {reason}")]
    Network {
        /// Sanitized detail.
        reason: String,
    },

    /// Contract skeleton not yet implemented (delivered by WP1127).
    #[error("TL1 simulator not implemented ({operation}): delivered by WP1127")]
    NotSupported {
        /// Operation invoked.
        operation: String,
    },
}

/// TL1 failure that can be injected on demand into the simulator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulatedFailure {
    /// Answers with `DENY` and the specified GR-831 error code (`IDNV`, `ICNV`, `SROF`...).
    Deny {
        /// 4-character TL1 error code.
        code: String,
        /// Optional comment.
        comment: Option<String>,
    },
    /// Does not emit the `;` terminator within the given delay.
    TerminatorDelay {
        /// Duration of the delay.
        duration: Duration,
    },
    /// Abruptly cuts the session during a response.
    SessionCut,
    /// Sends a malformed TL1 frame (no ATAG or valid terminator).
    InvalidFrame,
}

/// Startup parameters of a TL1 simulator.
#[derive(Debug, Clone)]
pub struct SimTl1Config {
    /// Target identifier (`TID`) announced in the TL1 headers.
    pub tid: String,
    /// User authorized for `ACT-USER`.
    pub username: String,
    /// Password authorized for `ACT-USER`.
    pub password: String,
    /// Initial responses associated with `(verb, aid)` pairs.
    pub initial_inventory: BTreeMap<String, Vec<String>>,
}

impl Default for SimTl1Config {
    fn default() -> Self {
        Self {
            tid: "SIM-TL1-1".to_owned(),
            username: "admin".to_owned(),
            password: "test-password".to_owned(),
            initial_inventory: BTreeMap::new(),
        }
    }
}

/// Administration handle of a running TL1 simulator.
#[derive(Debug)]
pub struct SimTl1Handle {
    addr: SocketAddr,
    host_key_fingerprint: String,
}

impl SimTl1Handle {
    /// Local TCP listen address of the TL1 simulator.
    pub fn address(&self) -> SocketAddr {
        self.addr
    }

    /// OpenSSH fingerprint (`SHA256:...`) of the host key exposed by the TL1 SSH server.
    pub fn host_key_fingerprint(&self) -> &str {
        &self.host_key_fingerprint
    }

    /// Returns the TL1 commands received (with passwords masked).
    pub async fn log(&self) -> Vec<String> {
        Vec::new()
    }

    /// Emits an autonomous message (`REPT ALM`, `REPT EVT`...) to the active sessions.
    pub async fn emit_autonomous(
        &self,
        _verb: &str,
        _payload_lines: &[String],
    ) -> Result<(), SimulatorError> {
        Err(SimulatorError::NotSupported {
            operation: "emit_autonomous".to_owned(),
        })
    }

    /// Injects a TL1 failure for the next command received.
    pub async fn inject(&self, _failure: SimulatedFailure) {}

    /// Cleanly stops the TL1 simulator.
    pub async fn stop(self) {}
}

/// Startup entry point of the TL1 simulator (implemented by WP1127).
#[derive(Debug, Default)]
pub struct SimTl1;

impl SimTl1 {
    /// Starts an SSH TL1 simulator listening on `127.0.0.1:0`.
    pub async fn start(_config: SimTl1Config) -> Result<SimTl1Handle, SimulatorError> {
        Err(SimulatorError::NotSupported {
            operation: "SimTl1::start".to_owned(),
        })
    }
}
