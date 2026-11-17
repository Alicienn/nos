//! In-memory CLI simulator over SSH/Telnet (independent oracle for `WP1125` / `WP1126`).
//!
//! WP1101 contract (section 9), implemented by WP1125.
//!
//! This module never depends on `nos-connect` or `nos-adapter` (`BRIEF-TECH-13`).
//!
//! The simulated device is invented (no vendor syntax). It is driven by a small state machine shared by
//! both transports:
//!
//! - it starts in user mode (`router>`: the configured prompt with its final `#` replaced by `>`);
//! - `enable` gives the privileged mode (`router#`); when `show_outputs` holds the reserved key
//!   `!enable-password`, the device asks `Password:` first;
//! - `configure terminal` gives the configuration mode (`router(config)#`); `end` and `exit` go back,
//!   `disable` returns to user mode;
//! - `show running-config` prints the configuration lines; in configuration mode every line is added to
//!   the configuration and `no <line>` removes it;
//! - any other key of `show_outputs` is a scripted `show` command; an unknown command answers
//!   `% Invalid input`;
//! - with a pagination prompt and a page size, long outputs are cut in pages and the next page is sent
//!   when the client sends any byte;
//! - Telnet asks `login:` then `Password:`; SSH uses password authentication and a shell channel.
//!
//! The journal ([`SimCliHandle::log`]) lists the commands received after the login. Passwords are never
//! kept in it, in a `Debug` output or in an error.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ConfigSsh, Handler, Msg, Session, run_stream,
};
use russh::{Channel, ChannelId, Disconnect};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

/// Error produced by the CLI simulator.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SimulatorError {
    /// SSH/TCP listen failure or configured authentication failure.
    #[error("CLI simulator error: {reason}")]
    Network {
        /// Sanitized detail.
        reason: String,
    },

    /// Operation not supported by the simulator.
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
#[derive(Clone)]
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
    /// Initial output set `command -> text`. The reserved key `!enable-password` holds the secondary
    /// (enable) password.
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

impl fmt::Debug for SimCliConfig {
    /// Never shows a password: the password is masked and `show_outputs` is reduced to its keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimCliConfig")
            .field("name", &self.name)
            .field("mode", &self.mode)
            .field("prompt", &self.prompt)
            .field("pagination_prompt", &self.pagination_prompt)
            .field("page_size", &self.page_size)
            .field(
                "show_outputs",
                &self.show_outputs.keys().collect::<Vec<_>>(),
            )
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Reserved `show_outputs` key holding the enable password.
const ENABLE_PASSWORD_KEY: &str = "!enable-password";
/// Longest accepted input line.
const MAX_LINE: usize = 4096;
/// Number of refused logins before a Telnet session is closed.
const MAX_LOGIN_FAILURES: u8 = 3;
/// Bound of the journal and of the configuration (oldest journal entries are dropped).
const MAX_ENTRIES: usize = 10_000;
/// Time allowed to connections to end when the simulator stops.
const STOP_GRACE: Duration = Duration::from_secs(2);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Mutable state shared by every session and the handle.
#[derive(Default)]
struct State {
    config_lines: Vec<String>,
    journal: Vec<String>,
    faults: VecDeque<SimulatedFailure>,
}

/// Immutable configuration and shared state.
struct Shared {
    config: SimCliConfig,
    enable_password: Option<String>,
    state: Mutex<State>,
}

/// Administration handle of a running CLI simulator.
pub struct SimCliHandle {
    addr: SocketAddr,
    host_key_fingerprint: String,
    shared: Arc<Shared>,
    stopping: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl fmt::Debug for SimCliHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimCliHandle")
            .field("addr", &self.addr)
            .field("host_key_fingerprint", &self.host_key_fingerprint)
            .finish_non_exhaustive()
    }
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

    /// Returns the CLI lines actually received on the session (never a password).
    pub async fn log(&self) -> Vec<String> {
        lock(&self.shared.state).journal.clone()
    }

    /// Returns the current configuration kept by the simulator.
    pub async fn config(&self) -> Vec<String> {
        lock(&self.shared.state).config_lines.clone()
    }

    /// Injects a failure for the next command received.
    pub async fn inject(&self, failure: SimulatedFailure) {
        lock(&self.shared.state).faults.push_back(failure);
    }

    /// Cleanly stops the CLI simulator.
    pub async fn stop(self) {
        let _ = self.stopping.send(true);
        let _ = tokio::time::timeout(STOP_GRACE.saturating_mul(2), self.task).await;
    }
}

/// Startup entry point of the CLI simulator.
#[derive(Debug, Default)]
pub struct SimCli;

impl SimCli {
    /// Starts a CLI simulator listening on `127.0.0.1:0`.
    ///
    /// # Errors
    ///
    /// [`SimulatorError::Network`] if the listening socket or the SSH host key cannot be created.
    pub async fn start(config: SimCliConfig) -> Result<SimCliHandle, SimulatorError> {
        let network = |reason: String| SimulatorError::Network { reason };
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| network(e.to_string()))?;
        let addr = listener.local_addr().map_err(|e| network(e.to_string()))?;
        let mode = config.mode;
        let ssh = match mode {
            SimCliTransportMode::Ssh => {
                let key = generate_host_key()?;
                let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
                let ssh_config = Arc::new(ConfigSsh {
                    keys: vec![key],
                    auth_rejection_time: Duration::from_millis(5),
                    auth_rejection_time_initial: Some(Duration::ZERO),
                    inactivity_timeout: None,
                    ..ConfigSsh::default()
                });
                Some((ssh_config, fingerprint))
            }
            SimCliTransportMode::Telnet => None,
        };
        let host_key_fingerprint = ssh
            .as_ref()
            .map(|(_, fingerprint)| fingerprint.clone())
            .unwrap_or_default();
        let enable_password = config.show_outputs.get(ENABLE_PASSWORD_KEY).cloned();
        let shared = Arc::new(Shared {
            config,
            enable_password,
            state: Mutex::new(State::default()),
        });
        let (stopping, observer) = watch::channel(false);
        let task = tokio::spawn(accept_loop(
            Arc::clone(&shared),
            listener,
            ssh.map(|(ssh_config, _)| ssh_config),
            observer,
        ));
        Ok(SimCliHandle {
            addr,
            host_key_fingerprint,
            shared,
            stopping,
            task,
        })
    }
}

fn random_seed() -> [u8; 32] {
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut seed = [0_u8; 32];
    for (i, chunk) in seed.chunks_mut(8).enumerate() {
        let mut hash = state.build_hasher();
        hash.write_usize(i);
        hash.write_u128(time);
        hash.write_u32(std::process::id());
        chunk.copy_from_slice(&hash.finish().to_le_bytes());
    }
    seed
}

fn generate_host_key() -> Result<PrivateKey, SimulatorError> {
    let pair = Ed25519Keypair::from_seed(&random_seed());
    PrivateKey::new(KeypairData::Ed25519(pair), "nos-sim-cli").map_err(|e| {
        SimulatorError::Network {
            reason: format!("host key: {e}"),
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Device state machine (shared by SSH and Telnet)
// ---------------------------------------------------------------------------------------------

/// CLI mode of the simulated device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    User,
    Privileged,
    Config,
}

/// What the device waits for besides a command.
enum Pending {
    None,
    LoginUser,
    LoginPassword(String),
    EnablePassword,
    Paging(VecDeque<String>),
}

/// Effect asked from the connection by the state machine.
enum Action {
    Send(Vec<u8>),
    Sleep(Duration),
    Close,
}

/// Result of a command, before the injected failure is applied.
#[derive(Default)]
struct Outcome {
    lines: VecDeque<String>,
    close: bool,
    ask_password: bool,
}

struct Engine {
    shared: Arc<Shared>,
    mode: Mode,
    pending: Pending,
    line: Vec<u8>,
    skip_lf: bool,
    login_failures: u8,
}

impl Engine {
    fn new(shared: Arc<Shared>, login: bool) -> Self {
        Self {
            shared,
            mode: Mode::User,
            pending: if login {
                Pending::LoginUser
            } else {
                Pending::None
            },
            line: Vec::new(),
            skip_lf: false,
            login_failures: 0,
        }
    }

    fn prompt(&self) -> String {
        let base = self.shared.config.prompt.trim_end_matches(['#', '>']);
        match self.mode {
            Mode::User => format!("{base}>"),
            Mode::Privileged => format!("{base}#"),
            Mode::Config => format!("{base}(config)#"),
        }
    }

    /// First bytes sent when the session opens.
    fn start(&mut self) -> Vec<Action> {
        match self.pending {
            Pending::LoginUser => vec![Action::Send(b"\r\nlogin: ".to_vec())],
            _ => vec![Action::Send(self.prompt().into_bytes())],
        }
    }

    /// Feeds one received byte (line ends: CR LF, CR NUL, CR or LF).
    fn feed(&mut self, byte: u8) -> Vec<Action> {
        if self.skip_lf {
            self.skip_lf = false;
            if byte == b'\n' || byte == 0 {
                return Vec::new();
            }
        }
        if byte == b'\r' {
            self.skip_lf = true;
        }
        if matches!(self.pending, Pending::Paging(_)) {
            return self.next_page();
        }
        match byte {
            b'\r' | b'\n' => self.end_of_line(),
            0x08 | 0x7f => {
                self.line.pop();
                Vec::new()
            }
            b if b >= 0x20 || b == b'\t' => {
                if self.line.len() < MAX_LINE {
                    self.line.push(b);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn next_page(&mut self) -> Vec<Action> {
        match std::mem::replace(&mut self.pending, Pending::None) {
            Pending::Paging(rest) => self.emit(rest),
            other => {
                self.pending = other;
                Vec::new()
            }
        }
    }

    fn end_of_line(&mut self) -> Vec<Action> {
        let raw = String::from_utf8_lossy(&std::mem::take(&mut self.line)).into_owned();
        match std::mem::replace(&mut self.pending, Pending::None) {
            Pending::LoginUser => {
                self.pending = Pending::LoginPassword(raw.trim().to_owned());
                vec![Action::Send(b"Password: ".to_vec())]
            }
            Pending::LoginPassword(user) => self.check_login(&user, &raw),
            Pending::EnablePassword => self.check_enable(&raw),
            Pending::Paging(rest) => {
                self.pending = Pending::Paging(rest);
                Vec::new()
            }
            Pending::None => self.command(raw.trim()),
        }
    }

    fn check_login(&mut self, user: &str, password: &str) -> Vec<Action> {
        let config = &self.shared.config;
        if user == config.username && password == config.password {
            self.mode = Mode::User;
            let welcome = format!("\r\nWelcome to {}\r\n{}", config.name, self.prompt());
            return vec![Action::Send(welcome.into_bytes())];
        }
        self.login_failures = self.login_failures.saturating_add(1);
        if self.login_failures >= MAX_LOGIN_FAILURES {
            return vec![
                Action::Send(b"\r\nLogin incorrect\r\n".to_vec()),
                Action::Close,
            ];
        }
        self.pending = Pending::LoginUser;
        vec![Action::Send(b"\r\nLogin incorrect\r\nlogin: ".to_vec())]
    }

    fn check_enable(&mut self, password: &str) -> Vec<Action> {
        if self.shared.enable_password.as_deref() == Some(password) {
            self.mode = Mode::Privileged;
            return vec![Action::Send(format!("\r\n{}", self.prompt()).into_bytes())];
        }
        let text = format!("\r\n% Access denied\r\n{}", self.prompt());
        vec![Action::Send(text.into_bytes())]
    }

    /// Sends the lines (paginated if configured) followed by the prompt.
    fn emit(&mut self, mut lines: VecDeque<String>) -> Vec<Action> {
        let config = &self.shared.config;
        let paging = match (&config.pagination_prompt, config.page_size) {
            (Some(prompt), Some(size)) if size > 0 => Some((prompt.clone(), size)),
            _ => None,
        };
        let mut out = String::new();
        if let Some((prompt, size)) = paging
            && lines.len() > size
        {
            for _ in 0..size {
                if let Some(line) = lines.pop_front() {
                    out.push_str(&line);
                    out.push_str("\r\n");
                }
            }
            out.push_str(&prompt);
            self.pending = Pending::Paging(lines);
            return vec![Action::Send(out.into_bytes())];
        }
        for line in lines {
            out.push_str(&line);
            out.push_str("\r\n");
        }
        out.push_str(&self.prompt());
        self.pending = Pending::None;
        vec![Action::Send(out.into_bytes())]
    }

    fn command(&mut self, line: &str) -> Vec<Action> {
        if line.is_empty() {
            return vec![Action::Send(self.prompt().into_bytes())];
        }
        let fault = {
            let mut state = lock(&self.shared.state);
            if state.journal.len() >= MAX_ENTRIES {
                state.journal.remove(0);
            }
            state.journal.push(line.to_owned());
            state.faults.pop_front()
        };
        match &fault {
            Some(SimulatedFailure::CommandError { message }) => {
                return self.emit(VecDeque::from([message.clone()]));
            }
            Some(SimulatedFailure::Silence { duration }) => {
                return vec![Action::Sleep(*duration)];
            }
            _ => {}
        }
        let mut outcome = self.run(line);
        if outcome.close {
            return vec![Action::Close];
        }
        if outcome.ask_password {
            self.pending = Pending::EnablePassword;
            return vec![Action::Send(b"Password: ".to_vec())];
        }
        match fault {
            Some(SimulatedFailure::AbruptCut { after_bytes }) => {
                let mut text = Vec::new();
                for (index, text_line) in outcome.lines.iter().enumerate() {
                    if index > 0 {
                        text.extend_from_slice(b"\r\n");
                    }
                    text.extend_from_slice(text_line.as_bytes());
                }
                text.truncate(after_bytes);
                let mut actions = Vec::new();
                if !text.is_empty() {
                    actions.push(Action::Send(text));
                }
                actions.push(Action::Close);
                actions
            }
            Some(SimulatedFailure::AnsiNoise) => {
                outcome
                    .lines
                    .push_front("\u{1b}[2J\u{1b}[31m\u{7}".to_owned());
                outcome.lines.push_back("\u{1b}[0m".to_owned());
                self.emit(outcome.lines)
            }
            _ => self.emit(outcome.lines),
        }
    }

    /// Runs a command in the current mode.
    fn run(&mut self, command: &str) -> Outcome {
        let mut outcome = Outcome::default();
        match (self.mode, command) {
            (Mode::User, "enable") => {
                if self.shared.enable_password.is_some() {
                    outcome.ask_password = true;
                } else {
                    self.mode = Mode::Privileged;
                }
            }
            (Mode::Privileged, "enable") => {}
            (Mode::Privileged, "disable") => self.mode = Mode::User,
            (Mode::Privileged, "configure terminal") => self.mode = Mode::Config,
            (Mode::User, "configure terminal") => outcome
                .lines
                .push_back("% Invalid input: privileged mode required".to_owned()),
            (Mode::Config, "end" | "exit") => self.mode = Mode::Privileged,
            (Mode::Privileged, "exit") => self.mode = Mode::User,
            (Mode::User, "exit") => outcome.close = true,
            (Mode::Privileged, "show running-config") => {
                outcome.lines = lock(&self.shared.state)
                    .config_lines
                    .iter()
                    .cloned()
                    .collect();
            }
            (Mode::User | Mode::Privileged, _) => {
                match self
                    .shared
                    .config
                    .show_outputs
                    .get(command)
                    .filter(|_| !command.starts_with('!'))
                {
                    Some(text) => outcome.lines.extend(text.lines().map(str::to_owned)),
                    None => outcome.lines.push_back(invalid_input()),
                }
            }
            (Mode::Config, _) => self.configure(command, &mut outcome),
        }
        outcome
    }

    fn configure(&mut self, command: &str, outcome: &mut Outcome) {
        if command.starts_with("show ") {
            outcome.lines.push_back(invalid_input());
            return;
        }
        let mut state = lock(&self.shared.state);
        if let Some(rest) = command.strip_prefix("no ") {
            let target = rest.trim();
            state
                .config_lines
                .retain(|line| line != target && !line.starts_with(&format!("{target} ")));
        } else if !state.config_lines.iter().any(|line| line == command) {
            if state.config_lines.len() >= MAX_ENTRIES {
                outcome
                    .lines
                    .push_back("% Configuration is full".to_owned());
            } else {
                state.config_lines.push(command.to_owned());
            }
        }
    }
}

fn invalid_input() -> String {
    "% Invalid input detected at '^' marker.".to_owned()
}

// ---------------------------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------------------------

async fn accept_loop(
    shared: Arc<Shared>,
    listener: TcpListener,
    ssh: Option<Arc<ConfigSsh>>,
    mut stopping: watch::Receiver<bool>,
) {
    let mut connections: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            _ = stopping.changed() => break,
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let shared = Arc::clone(&shared);
                let observer = stopping.clone();
                match &ssh {
                    Some(config) => {
                        connections.spawn(serve_ssh(shared, Arc::clone(config), socket, observer));
                    }
                    None => {
                        connections.spawn(serve_telnet(shared, socket, observer));
                    }
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    drop(listener);
    let waiting = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(STOP_GRACE, waiting).await;
    connections.abort_all();
}

/// Executes actions on a writer. Returns `false` when the connection must end.
async fn run_actions<W: AsyncWrite + Unpin>(
    writer: &mut W,
    actions: Vec<Action>,
    telnet: bool,
    stopping: &mut watch::Receiver<bool>,
) -> bool {
    for action in actions {
        match action {
            Action::Send(bytes) => {
                let wire = if telnet { escape_iac(bytes) } else { bytes };
                if writer.write_all(&wire).await.is_err() || writer.flush().await.is_err() {
                    return false;
                }
            }
            Action::Sleep(duration) => {
                tokio::select! {
                    () = tokio::time::sleep(duration) => {}
                    _ = stopping.changed() => return false,
                }
            }
            Action::Close => {
                let _ = writer.shutdown().await;
                return false;
            }
        }
    }
    true
}

fn escape_iac(bytes: Vec<u8>) -> Vec<u8> {
    if !bytes.contains(&IAC) {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len().saturating_add(4));
    for byte in bytes {
        out.push(byte);
        if byte == IAC {
            out.push(IAC);
        }
    }
    out
}

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TelnetState {
    Data,
    Iac,
    Option(u8),
    Sb,
    SbIac,
}

/// Minimal Telnet decoder of the server side: strips negotiations and refuses every option.
struct TelnetInput {
    state: TelnetState,
}

impl TelnetInput {
    fn feed(&mut self, input: &[u8], data: &mut Vec<u8>, reply: &mut Vec<u8>) {
        for &byte in input {
            self.state = match (self.state, byte) {
                (TelnetState::Data, IAC) => TelnetState::Iac,
                (TelnetState::Data, other) => {
                    data.push(other);
                    TelnetState::Data
                }
                (TelnetState::Iac, IAC) => {
                    data.push(IAC);
                    TelnetState::Data
                }
                (TelnetState::Iac, WILL | WONT | DO | DONT) => TelnetState::Option(byte),
                (TelnetState::Iac, SB) => TelnetState::Sb,
                (TelnetState::Iac, _) => TelnetState::Data,
                (TelnetState::Option(command), option) => {
                    match command {
                        DO => reply.extend_from_slice(&[IAC, WONT, option]),
                        WILL => reply.extend_from_slice(&[IAC, DONT, option]),
                        _ => {}
                    }
                    TelnetState::Data
                }
                (TelnetState::Sb, IAC) => TelnetState::SbIac,
                (TelnetState::Sb, _) => TelnetState::Sb,
                (TelnetState::SbIac, SE) => TelnetState::Data,
                (TelnetState::SbIac, _) => TelnetState::Sb,
            };
        }
    }
}

async fn serve_telnet(shared: Arc<Shared>, socket: TcpStream, mut stopping: watch::Receiver<bool>) {
    let _ = socket.set_nodelay(true);
    let (mut reader, mut writer) = socket.into_split();
    let mut engine = Engine::new(shared, true);
    let mut input = TelnetInput {
        state: TelnetState::Data,
    };
    let opening = engine.start();
    if !run_actions(&mut writer, opening, true, &mut stopping).await {
        return;
    }
    let mut buffer = [0_u8; 1024];
    loop {
        let count = tokio::select! {
            _ = stopping.changed() => return,
            read = reader.read(&mut buffer) => match read {
                Ok(0) | Err(_) => return,
                Ok(count) => count,
            },
        };
        let mut data = Vec::new();
        let mut reply = Vec::new();
        input.feed(buffer.get(..count).unwrap_or(&[]), &mut data, &mut reply);
        if !reply.is_empty() && writer.write_all(&reply).await.is_err() {
            return;
        }
        for byte in data {
            let actions = engine.feed(byte);
            if !run_actions(&mut writer, actions, true, &mut stopping).await {
                return;
            }
        }
    }
}

async fn serve_ssh(
    shared: Arc<Shared>,
    config: Arc<ConfigSsh>,
    socket: TcpStream,
    mut stopping: watch::Receiver<bool>,
) {
    let handler = SshHandler {
        shared,
        channels: HashMap::new(),
        engines: HashMap::new(),
    };
    let Ok(mut session) = run_stream(config, socket, handler).await else {
        return;
    };
    let handle = session.handle();
    tokio::select! {
        _ = stopping.changed() => {
            let _ = handle
                .disconnect(
                    Disconnect::ByApplication,
                    "simulator stopped".to_owned(),
                    "en".to_owned(),
                )
                .await;
        }
        _ = &mut session => {}
    }
}

/// `russh` handler of an SSH connection: password authentication and shell channel.
struct SshHandler {
    shared: Arc<Shared>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    engines: HashMap<ChannelId, Engine>,
}

impl SshHandler {
    /// Applies the actions to the channel. Returns `true` if the channel must be closed.
    async fn apply(
        session: &mut Session,
        channel: ChannelId,
        actions: Vec<Action>,
    ) -> Result<bool, russh::Error> {
        for action in actions {
            match action {
                Action::Send(bytes) => session.data(channel, bytes)?,
                Action::Sleep(duration) => tokio::time::sleep(duration).await,
                Action::Close => {
                    session.eof(channel)?;
                    session.close(channel)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

impl Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let config = &self.shared.config;
        Ok(if user == config.username && password == config.password {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        response: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        response.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let mut engine = Engine::new(Arc::clone(&self.shared), false);
        let opening = engine.start();
        if Self::apply(session, channel, opening).await? {
            self.engines.remove(&channel);
            return Ok(());
        }
        self.engines.insert(channel, engine);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut closed = false;
        if let Some(engine) = self.engines.get_mut(&channel) {
            for &byte in data {
                let actions = engine.feed(byte);
                if Self::apply(session, channel, actions).await? {
                    closed = true;
                    break;
                }
            }
        }
        if closed {
            self.engines.remove(&channel);
            self.channels.remove(&channel);
        }
        Ok(())
    }
}
