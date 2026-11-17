//! In-memory CLI simulator over SSH/Telnet (independent oracle for `WP1125` / `WP1126`).
//!
//! WP1101 contract (section 9); the full implementation is delivered in WP1125.
//!
//! This module never depends on `nos-connect` or `nos-adapter` (`BRIEF-TECH-13`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;

/// Error produced by the CLI simulator.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SimulatorError {
    /// SSH/TCP listen failure or configured authentication failure.
    #[error("CLI simulator error: {reason}")]
    Network {
        /// Sanitized detail.
        reason: String,
    },

    /// Contract skeleton not yet implemented (delivered by WP1125).
    #[error("CLI simulator not implemented ({operation}): delivered by WP1125")]
    NotSupported {
        /// Operation invoked.
        operation: String,
    },
}

/// Transport protocol exposed by the CLI simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SimCliTransportMode {
    /// Interactive SSH server (shell).
    #[default]
    Ssh,
    /// Raw Telnet server (RFC 854, IAC negotiation).
    Telnet,
}

/// Failure that can be injected on demand into the CLI simulator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulatedFailure {
    /// The device stops answering the next command.
    Silence {
        /// Duration of the silence before a possible cut.
        duration: Duration,
    },
    /// Returns a CLI error response (e.g. `% Invalid input`).
    CommandError {
        /// Error message returned to the caller.
        message: String,
    },
    /// Abruptly cuts the session after `after_bytes` bytes.
    AbruptCut {
        /// Number of bytes sent before the cut.
        after_bytes: usize,
    },
    /// Emits stray binary or ANSI sequences.
    AnsiNoise,
}

/// Startup parameters of a CLI simulator.
#[derive(Debug, Clone)]
pub struct SimCliConfig {
    /// Logical name of the simulated device.
    pub name: String,
    /// Exposed transport (SSH by default, or explicit Telnet).
    pub mode: SimCliTransportMode,
    /// Displayed prompt string (`router#`).
    pub prompt: String,
    /// Optional pagination prompt (`--More--`).
    pub pagination_prompt: Option<String>,
    /// Maximum number of lines before pagination, if enabled.
    pub page_size: Option<usize>,
    /// Initial output set `command -> text`.
    pub show_outputs: BTreeMap<String, String>,
    /// Authorized user.
    pub username: String,
    /// Authorized password (for test SSH/Telnet).
    pub password: String,
}

impl Default for SimCliConfig {
    fn default() -> Self {
        Self {
            name: "sim-cli-1".to_owned(),
            mode: SimCliTransportMode::Ssh,
            prompt: "router#".to_owned(),
            pagination_prompt: None,
            page_size: None,
            show_outputs: BTreeMap::new(),
            username: "admin".to_owned(),
            password: "test-password".to_owned(),
        }
    }
}

/// Administration handle of a running CLI simulator.
#[derive(Debug)]
pub struct SimCliHandle {
    addr: SocketAddr,
    host_key_fingerprint: String,
}

impl SimCliHandle {
    /// Local TCP listen address of the CLI simulator.
    pub fn address(&self) -> SocketAddr {
        self.addr
    }

    /// OpenSSH fingerprint (`SHA256:...`) of the host key in SSH mode, or an empty string in Telnet.
    pub fn host_key_fingerprint(&self) -> &str {
        &self.host_key_fingerprint
    }

    /// Returns the CLI lines actually received on the session.
    pub async fn log(&self) -> Vec<String> {
        Vec::new()
    }

    /// Returns the current configuration kept by the simulator.
    pub async fn config(&self) -> Vec<String> {
        Vec::new()
    }

    /// Injects a failure for the next command received.
    pub async fn inject(&self, _failure: SimulatedFailure) {}

    /// Cleanly stops the CLI simulator.
    pub async fn stop(self) {}
}

/// Startup entry point of the CLI simulator (implemented by WP1125).
#[derive(Debug, Default)]
pub struct SimCli;

impl SimCli {
    /// Starts a CLI simulator listening on `127.0.0.1:0`.
    pub async fn start(_config: SimCliConfig) -> Result<SimCliHandle, SimulatorError> {
        Err(SimulatorError::NotSupported {
            operation: "SimCli::start".to_owned(),
        })
    }
}
