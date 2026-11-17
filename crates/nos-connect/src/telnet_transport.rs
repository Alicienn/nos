//! Telnet transport (RFC 854 / RFC 855) implementing [`TransportCli`] in explicit opt-in mode.
//!
//! WP1101 contract (section 9), implemented by WP1125.
//!
//! Per the security requirements (`BRIEF-SEC-2`), Telnet is refused by default unless
//! [`TelnetConfig::allow_telnet`] is explicitly set to `true`. No authentication secret
//! may appear in logs or in error messages.
//!
//! Behaviour of [`TelnetTransport::connect`]:
//! - nothing is opened when `allow_telnet` is `false`;
//! - the login dialog is driven by the prompts of the device (`login:`, `Password:`): the user name is
//!   only sent after its prompt, the password only after its prompt;
//! - the banner and the first device prompt that follow the login are consumed;
//! - the whole procedure is bounded by [`TelnetConfig::connect_timeout`].
//!
//! On the wire, `\n` written by the caller becomes CR LF and a data byte 0xFF is doubled; on reading, CR LF
//! becomes `\n`, CR NUL becomes `\r`, a doubled 0xFF becomes one byte and every option negotiation is
//! answered (SUPPRESS-GO-AHEAD is accepted, everything else is refused).

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::errors::ConnectionError;
use crate::netconf_transport::Secret;
use crate::plugin_cli::TransportCli;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const SUPPRESS_GO_AHEAD: u8 = 3;

/// Time without new data after which a prompt candidate is accepted as the first device prompt.
const SETTLE: Duration = Duration::from_millis(100);
/// Quiet time after a password prompt before the password is sent.
const SECRET_SETTLE: Duration = Duration::from_millis(300);
/// Largest amount of text kept while the login dialog is running.
const LOGIN_TEXT_LIMIT: usize = 16 * 1024;
/// Write timeout of the socket.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Phrases of a device that refuses the login (compared in lower case).
const DENIAL_PHRASES: [&str; 6] = [
    "login incorrect",
    "login failed",
    "authentication failed",
    "access denied",
    "permission denied",
    "invalid password",
];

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

/// State of the byte-stream decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderState {
    Data,
    Cr,
    Iac,
    Option(u8),
    Sb,
    SbIac,
}

/// Decoder of the received Telnet stream: removes negotiations (and answers them) and normalizes line ends.
#[derive(Debug)]
struct Decoder {
    state: DecoderState,
    local_sga: bool,
    remote_sga: bool,
}

impl Decoder {
    fn new() -> Self {
        Self {
            state: DecoderState::Data,
            local_sga: false,
            remote_sga: false,
        }
    }

    /// Decodes `input`: application data is appended to `data`, negotiation answers to `reply`.
    fn feed(&mut self, input: &[u8], data: &mut Vec<u8>, reply: &mut Vec<u8>) {
        for &byte in input {
            self.step(byte, data, reply);
        }
    }

    fn step(&mut self, byte: u8, data: &mut Vec<u8>, reply: &mut Vec<u8>) {
        match self.state {
            DecoderState::Data => self.data_byte(byte, data),
            DecoderState::Cr => match byte {
                b'\n' => {
                    data.push(b'\n');
                    self.state = DecoderState::Data;
                }
                0 => {
                    data.push(b'\r');
                    self.state = DecoderState::Data;
                }
                IAC => {
                    data.push(b'\r');
                    self.state = DecoderState::Iac;
                }
                b'\r' => data.push(b'\r'),
                other => {
                    data.push(b'\r');
                    data.push(other);
                    self.state = DecoderState::Data;
                }
            },
            DecoderState::Iac => {
                self.state = match byte {
                    IAC => {
                        data.push(IAC);
                        DecoderState::Data
                    }
                    WILL | WONT | DO | DONT => DecoderState::Option(byte),
                    SB => DecoderState::Sb,
                    _ => DecoderState::Data,
                };
            }
            DecoderState::Option(command) => {
                self.negotiate(command, byte, reply);
                self.state = DecoderState::Data;
            }
            DecoderState::Sb => {
                if byte == IAC {
                    self.state = DecoderState::SbIac;
                }
            }
            DecoderState::SbIac => {
                self.state = match byte {
                    SE => DecoderState::Data,
                    _ => DecoderState::Sb,
                };
            }
        }
    }

    fn data_byte(&mut self, byte: u8, data: &mut Vec<u8>) {
        match byte {
            IAC => self.state = DecoderState::Iac,
            b'\r' => self.state = DecoderState::Cr,
            other => data.push(other),
        }
    }

    /// Answers one option request: SUPPRESS-GO-AHEAD is accepted once in each direction, other options refused.
    fn negotiate(&mut self, command: u8, option: u8, reply: &mut Vec<u8>) {
        match command {
            DO if option == SUPPRESS_GO_AHEAD => {
                if !self.local_sga {
                    self.local_sga = true;
                    reply.extend_from_slice(&[IAC, WILL, option]);
                }
            }
            DO => reply.extend_from_slice(&[IAC, WONT, option]),
            WILL if option == SUPPRESS_GO_AHEAD => {
                if !self.remote_sga {
                    self.remote_sga = true;
                    reply.extend_from_slice(&[IAC, DO, option]);
                }
            }
            WILL => reply.extend_from_slice(&[IAC, DONT, option]),
            DONT if option == SUPPRESS_GO_AHEAD => self.local_sga = false,
            WONT if option == SUPPRESS_GO_AHEAD => self.remote_sga = false,
            _ => {}
        }
    }
}

/// Encodes bytes for the wire: `\n` -> CR LF, lone CR -> CR NUL, 0xFF doubled.
fn encode_outgoing(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_add(8));
    let mut iter = bytes.iter().copied().peekable();
    while let Some(byte) = iter.next() {
        match byte {
            IAC => out.extend_from_slice(&[IAC, IAC]),
            b'\r' => {
                if iter.peek() == Some(&b'\n') {
                    iter.next();
                    out.extend_from_slice(b"\r\n");
                } else {
                    out.extend_from_slice(&[b'\r', 0]);
                }
            }
            b'\n' => out.extend_from_slice(b"\r\n"),
            other => out.push(other),
        }
    }
    out
}

/// Result of one read attempt on the socket.
#[derive(Debug, PartialEq, Eq)]
enum Fill {
    Data,
    Timeout,
    Eof,
}

/// Phase of the login dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    User,
    Password,
    Prompt,
}

/// CLI transport over a TCP Telnet socket with IAC negotiation (RFC 854).
#[derive(Debug)]
pub struct TelnetTransport {
    config: TelnetConfig,
    stream: TcpStream,
    decoder: Decoder,
    pending: Vec<u8>,
    closed: bool,
}

impl TelnetTransport {
    /// Opens a Telnet session after first checking `config.allow_telnet == true`.
    ///
    /// The login dialog is run, then the banner and the first prompt are consumed.
    ///
    /// # Errors
    ///
    /// - `UnsupportedTransport` if `allow_telnet` is `false` (nothing is opened);
    /// - `Network` if the TCP connection fails;
    /// - `TimeoutExceeded` if the connection and login do not end within `connect_timeout`;
    /// - `AuthenticationDenied` if the device refuses the credentials;
    /// - `ClosedSession` if the device closes the connection during the login.
    pub fn connect(config: TelnetConfig) -> Result<Self, ConnectionError> {
        if !config.allow_telnet {
            return Err(ConnectionError::UnsupportedTransport {
                transport: "telnet (disabled by default: allow_telnet=false)".to_owned(),
            });
        }
        let deadline = Instant::now()
            .checked_add(config.connect_timeout)
            .unwrap_or_else(Instant::now);
        let stream = open_stream(&config, deadline)?;
        let mut transport = Self {
            config,
            stream,
            decoder: Decoder::new(),
            pending: Vec::new(),
            closed: false,
        };
        transport.login(deadline)?;
        tracing::warn!(
            host = %transport.config.host,
            port = transport.config.port,
            "cleartext Telnet session opened: credentials and data are not encrypted"
        );
        Ok(transport)
    }

    /// Returns the configuration (secrets masked in `Debug`).
    pub fn config(&self) -> &TelnetConfig {
        &self.config
    }

    fn host_port(&self) -> String {
        format!("{}:{}", self.config.host, self.config.port)
    }

    fn timeout_error(&self) -> ConnectionError {
        ConnectionError::TimeoutExceeded {
            operation: "connection".to_owned(),
            duration: self.config.connect_timeout,
        }
    }

    fn denied(&self) -> ConnectionError {
        ConnectionError::AuthenticationDenied {
            host: self.host_port(),
            user: self.config.username.clone().unwrap_or_default(),
        }
    }

    /// Converts an I/O error (no secret in it) and marks the session as closed.
    fn io_error(&mut self, error: &std::io::Error) -> ConnectionError {
        self.closed = true;
        match error.kind() {
            ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof => ConnectionError::ClosedSession,
            kind => ConnectionError::Network {
                host: self.host_port(),
                message: kind.to_string(),
            },
        }
    }

    fn send_raw(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
        let outcome = self
            .stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush());
        outcome.map_err(|e| self.io_error(&e))
    }

    fn send_text_line(&mut self, text: &str) -> Result<(), ConnectionError> {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(b'\n');
        let wire = encode_outgoing(&bytes);
        self.send_raw(&wire)
    }

    /// Reads once (at most `wait`), decodes, answers the negotiations and appends the data to `out`.
    fn fill(&mut self, wait: Duration, out: &mut Vec<u8>) -> Result<Fill, ConnectionError> {
        let wait = wait.max(Duration::from_millis(1));
        if let Err(e) = self.stream.set_read_timeout(Some(wait)) {
            return Err(self.io_error(&e));
        }
        let mut buffer = [0_u8; 4096];
        match self.stream.read(&mut buffer) {
            Ok(0) => Ok(Fill::Eof),
            Ok(count) => {
                let received = buffer.get(..count).unwrap_or(&[]);
                let mut reply = Vec::new();
                self.decoder.feed(received, out, &mut reply);
                if !reply.is_empty() {
                    self.send_raw(&reply)?;
                }
                Ok(Fill::Data)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Ok(Fill::Timeout)
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(Fill::Data),
            Err(e) => Err(self.io_error(&e)),
        }
    }

    /// Login dialog, then banner and first prompt.
    fn login(&mut self, deadline: Instant) -> Result<(), ConnectionError> {
        let mut phase = if self.config.username.is_some() {
            Phase::User
        } else if self.config.password.is_some() {
            Phase::Password
        } else {
            Phase::Prompt
        };
        let mut text: Vec<u8> = Vec::new();
        loop {
            let tail = last_line_lower(&text);
            let mut candidate = false;
            if ends_with_any(&tail, &["login:", "username:", "user name:", "user:"]) {
                if phase != Phase::User {
                    return Err(self.denied());
                }
                let user = self.config.username.clone().unwrap_or_default();
                self.send_text_line(&user)?;
                phase = if self.config.password.is_some() {
                    Phase::Password
                } else {
                    Phase::Prompt
                };
                text.clear();
                continue;
            }
            if tail.ends_with("password:") {
                let Some(password) = self.config.password.as_ref().map(|p| p.expose().to_owned())
                else {
                    return Err(self.denied());
                };
                if phase == Phase::Prompt {
                    return Err(self.denied());
                }
                // The password is only sent once the prompt has been quiet for a moment: the device must
                // have finished writing it (and its terminal setup) before it reads the secret.
                let wait = deadline
                    .saturating_duration_since(Instant::now())
                    .min(SECRET_SETTLE);
                let mut chunk = Vec::new();
                match self.fill(wait, &mut chunk)? {
                    Fill::Data => {
                        text.extend_from_slice(&chunk);
                        continue;
                    }
                    Fill::Timeout => {}
                    Fill::Eof => {
                        self.closed = true;
                        return Err(self.denied());
                    }
                }
                self.send_text_line(&password)?;
                phase = Phase::Prompt;
                text.clear();
                continue;
            }
            if phase == Phase::Prompt && denial_in(&text) {
                return Err(self.denied());
            }
            if is_prompt_like(&tail) {
                candidate = true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return if candidate {
                    Ok(())
                } else {
                    Err(self.timeout_error())
                };
            }
            let wait = if candidate {
                remaining.min(SETTLE)
            } else {
                remaining
            };
            let mut chunk = Vec::new();
            match self.fill(wait, &mut chunk)? {
                Fill::Data => {
                    text.extend_from_slice(&chunk);
                    if text.len() > LOGIN_TEXT_LIMIT {
                        let excess = text.len().saturating_sub(LOGIN_TEXT_LIMIT / 2);
                        text.drain(..excess);
                    }
                }
                Fill::Timeout => {
                    if candidate {
                        return Ok(());
                    }
                }
                Fill::Eof => {
                    self.closed = true;
                    return Err(if phase == Phase::Prompt {
                        self.denied()
                    } else {
                        ConnectionError::ClosedSession
                    });
                }
            }
        }
    }
}

/// Opens the TCP connection within the time left before `deadline`.
fn open_stream(config: &TelnetConfig, deadline: Instant) -> Result<TcpStream, ConnectionError> {
    let host_port = format!("{}:{}", config.host, config.port);
    let timeout_error = || ConnectionError::TimeoutExceeded {
        operation: "connection".to_owned(),
        duration: config.connect_timeout,
    };
    let addresses = (config.host.as_str(), config.port)
        .to_socket_addrs()
        .map_err(|e| ConnectionError::Network {
            host: host_port.clone(),
            message: e.kind().to_string(),
        })?;
    let mut last = ConnectionError::Network {
        host: host_port.clone(),
        message: "no address".to_owned(),
    };
    for address in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error());
        }
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
                return Ok(stream);
            }
            Err(e) if e.kind() == ErrorKind::TimedOut => last = timeout_error(),
            Err(e) => {
                last = ConnectionError::Network {
                    host: host_port.clone(),
                    message: e.kind().to_string(),
                };
            }
        }
    }
    Err(last)
}

/// Text after the last line feed, trimmed and in lower case.
fn last_line_lower(text: &[u8]) -> String {
    let start = text
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |pos| pos.saturating_add(1));
    let tail = text.get(start..).unwrap_or(&[]);
    String::from_utf8_lossy(tail).trim_end().to_lowercase()
}

fn ends_with_any(text: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| text.ends_with(suffix))
}

/// A last line that looks like a device prompt (`router#`, `router>`, `user@host$`).
fn is_prompt_like(tail: &str) -> bool {
    !tail.is_empty() && tail.len() <= 256 && ends_with_any(tail, &["#", ">", "$"])
}

fn denial_in(text: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(text).to_lowercase();
    DENIAL_PHRASES.iter().any(|phrase| lower.contains(phrase))
}

impl TransportCli for TelnetTransport {
    fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
        if self.closed {
            return Err(ConnectionError::ClosedSession);
        }
        let wire = encode_outgoing(bytes);
        self.send_raw(&wire)
    }

    fn read(&mut self, timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
        if !self.pending.is_empty() {
            return Ok(std::mem::take(&mut self.pending));
        }
        if self.closed {
            return Err(ConnectionError::ClosedSession);
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let mut data = Vec::new();
            match self.fill(remaining, &mut data)? {
                Fill::Data => {
                    if !data.is_empty() {
                        return Ok(data);
                    }
                }
                Fill::Eof => {
                    self.closed = true;
                    return Err(ConnectionError::ClosedSession);
                }
                Fill::Timeout => {}
            }
            if Instant::now() >= deadline {
                return Err(ConnectionError::TimeoutExceeded {
                    operation: "read".to_owned(),
                    duration: timeout,
                });
            }
        }
    }
}
