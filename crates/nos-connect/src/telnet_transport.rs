//! Telnet transport (RFC 854 / RFC 855) implementing [`TransportCli`] in explicit opt-in mode.
//!
//! WP1101 contract (section 9); the full implementation is delivered in WP1125.
//!
//! Per the security requirements (`BRIEF-SEC-2`), Telnet is refused by default unless
//! [`TelnetConfig::allow_telnet`] is explicitly set to `true`. No authentication secret
//! may appear in logs or in error messages.

use std::fmt;
use std::time::Duration;

use crate::errors::ConnectionError;
use crate::netconf_transport::Secret;
use crate::plugin_cli::TransportCli;

/// Connection parameters of a [`TelnetTransport`].
#[derive(Clone)]
pub struct TelnetConfig {
    /// Target host or IP address.
    pub host: String,
    /// TCP port (23 by default).
    pub port: u16,
    /// Mandatory explicit consent to allow cleartext Telnet (`false` by default).
    pub allow_telnet: bool,
    /// Optional user name (`login:` / `Username:` prompt).
    pub username: Option<String>,
    /// Optional masked password (`Password:` prompt).
    pub password: Option<Secret>,
    /// Maximum time for TCP setup + banner + authentication.
    pub connect_timeout: Duration,
}

impl Default for TelnetConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 23,
            allow_telnet: false,
            username: None,
            password: None,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

impl fmt::Debug for TelnetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelnetConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("allow_telnet", &self.allow_telnet)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

/// CLI transport over a TCP Telnet socket with IAC negotiation (RFC 854).
#[derive(Debug)]
pub struct TelnetTransport {
    config: TelnetConfig,
    closed: bool,
}

impl TelnetTransport {
    /// Opens a Telnet session after first checking `config.allow_telnet == true`.
    pub fn connect(config: TelnetConfig) -> Result<Self, ConnectionError> {
        if !config.allow_telnet {
            return Err(ConnectionError::UnsupportedTransport {
                transport: "telnet (disabled by default: allow_telnet=false)".to_owned(),
            });
        }
        Err(ConnectionError::UnsupportedTransport {
            transport: "telnet (connect not implemented: delivered by WP1125)".to_owned(),
        })
    }

    /// Returns the configuration (secrets masked in `Debug`).
    pub fn config(&self) -> &TelnetConfig {
        &self.config
    }
}

impl TransportCli for TelnetTransport {
    fn write(&mut self, _bytes: &[u8]) -> Result<(), ConnectionError> {
        if self.closed {
            return Err(ConnectionError::ClosedSession);
        }
        Err(ConnectionError::ClosedSession)
    }

    fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
        if self.closed {
            return Err(ConnectionError::ClosedSession);
        }
        Err(ConnectionError::ClosedSession)
    }
}
