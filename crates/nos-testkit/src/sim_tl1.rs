//! In-memory TL1 (GR-831-CORE) simulator served over SSH (oracle for `WP1127`).
//!
//! WP1101 contract (section 9), implemented by WP1127.
//!
//! This module never depends on `nos-connect` or `nos-adapter` (`BRIEF-TECH-13`).
//!
//! The simulated device is invented (no vendor syntax):
//!
//! - it is an SSH server: the listen address answers with an SSH identification line and the TL1
//!   dialogue runs on a `shell` channel, after a password authentication with the configured user
//!   and password (the TL1 login `ACT-USER` is the real authentication; the SSH layer accepts the
//!   same credentials);
//! - a command is `VERB:TID:AID:CTAG:::PARAMS;`; a `;` inside double quotes does not end it; every
//!   command except `ACT-USER` is denied until the login succeeded;
//! - the login is `ACT-USER:TID:USER:CTAG:::PASSWORD;`, the logout `CANC-USER:TID:USER:CTAG;`
//!   (answered, then the channel is closed);
//! - the keys of `initial_inventory` are `VERB:AID` (for example `RTRV-PORT:FAC-1`), the values are
//!   the data lines (written between double quotes); `ENT-<MOD>`, `ED-<MOD>` and `DLT-<MOD>` on an
//!   AID create, change and delete the entity read back by `RTRV-<MOD>` (data line `AID,PARAMS`);
//!   `ED` or `RTRV` of an unknown entity, and an unknown verb, are answered `DENY`;
//! - answers are `\r\n\r\n   TID date time\r\nM  CTAG COMPLD|DENY\r\n   "data"\r\n;\r\n`.
//!
//! The journal ([`SimTl1Handle::log`]) lists the commands received, with the login password masked.
//! Passwords are never kept in it, in a `Debug` output or in an error.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ConfigSsh, Handle, Handler, Msg, Session, run_stream,
};
use russh::{Channel, ChannelId, Disconnect};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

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
#[derive(Clone)]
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

impl fmt::Debug for SimTl1Config {
    /// Never shows the password; the inventory is reduced to its keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimTl1Config")
            .field("tid", &self.tid)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "initial_inventory",
                &self.initial_inventory.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Longest accepted command (bytes); a longer one is dropped up to its terminator and denied.
const MAX_COMMAND: usize = 64 * 1024;
/// Bound of the journal and of the inventory (oldest journal entries are dropped).
const MAX_ENTRIES: usize = 10_000;
/// Longest journal entry (characters).
const MAX_JOURNAL_ENTRY: usize = 1024;
/// Time allowed to connections to end when the simulator stops.
const STOP_GRACE: Duration = Duration::from_secs(2);

// Error codes used by the simulator (GR-831 style, four capital letters).
const DENY_NOT_LOGGED_IN: &str = "PLNA";
const DENY_BAD_CREDENTIALS: &str = "IDNV";
const DENY_UNKNOWN_VERB: &str = "ICNV";
const DENY_UNKNOWN_ENTITY: &str = "IIAC";
const DENY_ENTITY_EXISTS: &str = "IEAE";
const DENY_BAD_TID: &str = "IITA";
const DENY_BAD_SYNTAX: &str = "IISP";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An open shell channel that receives autonomous messages.
struct Subscriber {
    connection: u64,
    channel: ChannelId,
    handle: Handle,
    logged_in: Arc<AtomicBool>,
}

/// Mutable state shared by every session and the handle.
#[derive(Default)]
struct State {
    /// `VERB:AID` (verb in capitals) -> data lines.
    inventory: BTreeMap<String, Vec<String>>,
    journal: Vec<String>,
    faults: VecDeque<SimulatedFailure>,
    subscribers: Vec<Subscriber>,
}

/// Immutable configuration and shared state.
struct Shared {
    config: SimTl1Config,
    state: Mutex<State>,
    next_atag: AtomicU64,
    next_connection: AtomicU64,
}

/// Administration handle of a running TL1 simulator.
pub struct SimTl1Handle {
    addr: SocketAddr,
    host_key_fingerprint: String,
    shared: Arc<Shared>,
    stopping: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl fmt::Debug for SimTl1Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimTl1Handle")
            .field("addr", &self.addr)
            .field("host_key_fingerprint", &self.host_key_fingerprint)
            .finish_non_exhaustive()
    }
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
        lock(&self.shared.state).journal.clone()
    }

    /// Emits an autonomous message (`REPT ALM`, `REPT EVT`...) to the active sessions.
    ///
    /// `verb` is the output code (for example `REPT ALM`). For an alarm the severity comes from the
    /// second comma-separated field of the first payload line (`CR`, `MJ`, `MN`; major otherwise);
    /// any other output code is sent as an autonomous event (`A`).
    ///
    /// # Errors
    ///
    /// [`SimulatorError::Network`] if the output code is empty or a value holds a control character
    /// (it would break the message framing).
    pub async fn emit_autonomous(
        &self,
        verb: &str,
        payload_lines: &[String],
    ) -> Result<(), SimulatorError> {
        let invalid = |reason: &str| SimulatorError::Network {
            reason: reason.to_owned(),
        };
        if verb.trim().is_empty() || verb.chars().any(char::is_control) {
            return Err(invalid("invalid autonomous output code"));
        }
        if payload_lines
            .iter()
            .any(|l| l.chars().any(char::is_control))
        {
            return Err(invalid("autonomous payload holds a control character"));
        }
        let severity = severity_for(verb, payload_lines.first().map(String::as_str));
        let atag = self.shared.next_atag.fetch_add(1, Ordering::Relaxed);
        let mut text = header(&self.shared.config.tid);
        text.push_str(&format!("{severity}  {atag} {}\r\n", verb.trim()));
        for line in payload_lines {
            text.push_str(&format!("   \"{}\"\r\n", escape_quoted(line)));
        }
        text.push_str(";\r\n");
        // Handles are cloned so that no lock is held while sending.
        let targets: Vec<(Handle, ChannelId)> = lock(&self.shared.state)
            .subscribers
            .iter()
            .filter(|s| s.logged_in.load(Ordering::Acquire))
            .map(|s| (s.handle.clone(), s.channel))
            .collect();
        for (handle, channel) in targets {
            // A client that already left is not an error for the administrator.
            let _ = handle.data(channel, text.clone().into_bytes()).await;
        }
        Ok(())
    }

    /// Injects a TL1 failure for the next command received.
    pub async fn inject(&self, failure: SimulatedFailure) {
        lock(&self.shared.state).faults.push_back(failure);
    }

    /// Cleanly stops the TL1 simulator.
    pub async fn stop(self) {
        let _ = self.stopping.send(true);
        let _ = tokio::time::timeout(STOP_GRACE.saturating_mul(2), self.task).await;
    }
}

/// Startup entry point of the TL1 simulator.
#[derive(Debug, Default)]
pub struct SimTl1;

impl SimTl1 {
    /// Starts an SSH TL1 simulator listening on `127.0.0.1:0`.
    ///
    /// # Errors
    ///
    /// [`SimulatorError::Network`] if the listening socket or the SSH host key cannot be created.
    pub async fn start(config: SimTl1Config) -> Result<SimTl1Handle, SimulatorError> {
        let network = |reason: String| SimulatorError::Network { reason };
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| network(e.to_string()))?;
        let addr = listener.local_addr().map_err(|e| network(e.to_string()))?;
        let key = generate_host_key()?;
        let host_key_fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let ssh_config = Arc::new(ConfigSsh {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: None,
            ..ConfigSsh::default()
        });
        let inventory = config
            .initial_inventory
            .iter()
            .map(|(key, lines)| (normalize_key(key), lines.clone()))
            .collect();
        let shared = Arc::new(Shared {
            config,
            state: Mutex::new(State {
                inventory,
                ..State::default()
            }),
            next_atag: AtomicU64::new(1),
            next_connection: AtomicU64::new(1),
        });
        let (stopping, observer) = watch::channel(false);
        let task = tokio::spawn(accept_loop(
            Arc::clone(&shared),
            listener,
            ssh_config,
            observer,
        ));
        Ok(SimTl1Handle {
            addr,
            host_key_fingerprint,
            shared,
            stopping,
            task,
        })
    }
}

/// Inventory key with the verb in capitals (`rtrv-port:FAC-1` -> `RTRV-PORT:FAC-1`).
fn normalize_key(key: &str) -> String {
    match key.split_once(':') {
        Some((verb, aid)) => format!("{}:{aid}", verb.trim().to_ascii_uppercase()),
        None => key.trim().to_ascii_uppercase(),
    }
}

fn random_seed() -> [u8; 32] {
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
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
    PrivateKey::new(KeypairData::Ed25519(pair), "nos-sim-tl1").map_err(|e| {
        SimulatorError::Network {
            reason: format!("host key: {e}"),
        }
    })
}

// ---------------------------------------------------------------------------------------------
// TL1 text helpers
// ---------------------------------------------------------------------------------------------

/// Severity prefix of an autonomous message.
fn severity_for(verb: &str, first_payload: Option<&str>) -> &'static str {
    if !verb.to_ascii_uppercase().ends_with("ALM") {
        return "A";
    }
    let level = first_payload
        .and_then(|line| line.split(',').nth(1))
        .map(|field| field.trim().to_ascii_uppercase());
    match level.as_deref() {
        Some("CR") => "*C",
        Some("MN") => "*^",
        _ => "**",
    }
}

/// Escapes `"` and `\` for a quoted data line.
fn escape_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Keeps a value echoed from the client (CTAG) harmless inside a header line.
fn safe_token(value: &str) -> String {
    let token: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if token.is_empty() {
        "0".to_owned()
    } else {
        token
    }
}

/// Keeps a comment harmless inside `/* ... */` on one line.
fn safe_comment(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .replace("*/", "* /")
}

/// Days since 1970-01-01 to a (year, month, day) civil date.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `YY-MM-DD HH:MM:SS` (UTC).
fn timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let in_day = seconds.rem_euclid(86_400);
    format!(
        "{:02}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        year.rem_euclid(100),
        in_day / 3600,
        in_day % 3600 / 60,
        in_day % 60
    )
}

/// Blank line, then the header line `   TID date time`.
fn header(tid: &str) -> String {
    let tid: String = tid
        .chars()
        .map(|c| if c.is_control() || c == ' ' { '_' } else { c })
        .collect();
    format!("\r\n\r\n   {tid} {}\r\n", timestamp())
}

/// Splits `text` on `separator` outside double quotes (`\` escapes inside quotes).
fn split_unquoted(text: &str, separator: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            current.push(c);
            escaped = false;
        } else if in_quote && c == '\\' {
            current.push(c);
            escaped = true;
        } else if c == '"' {
            in_quote = !in_quote;
            current.push(c);
        } else if !in_quote && c == separator {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    parts.push(current);
    parts
}

/// Removes the quote delimiters and resolves the escapes inside the quotes.
fn unquote(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_quote = false;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            out.push(c);
            escaped = false;
        } else if in_quote && c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_quote = !in_quote;
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Device engine (one per shell channel)
// ---------------------------------------------------------------------------------------------

/// Effect asked from the connection by the engine.
enum Action {
    Send(Vec<u8>),
    Sleep(Duration),
    Close,
}

/// A parsed command.
struct Command {
    verb: String,
    tid: String,
    aid: String,
    ctag: String,
    params: String,
}

impl Command {
    fn parse(text: &str) -> Self {
        let blocks = split_unquoted(text.trim(), ':');
        let block = |index: usize| blocks.get(index).map(|b| b.trim().to_owned());
        Self {
            verb: block(0).unwrap_or_default().to_ascii_uppercase(),
            tid: block(1).unwrap_or_default(),
            aid: block(2).unwrap_or_default(),
            ctag: block(3).unwrap_or_default(),
            // The parameters are the seventh block; any further block is part of them.
            params: blocks.get(6..).unwrap_or_default().join(":"),
        }
    }
}

struct Engine {
    shared: Arc<Shared>,
    logged_in: Arc<AtomicBool>,
    input: Vec<u8>,
    in_quote: bool,
    escaped: bool,
    overflow: bool,
}

impl Engine {
    fn new(shared: Arc<Shared>, logged_in: Arc<AtomicBool>) -> Self {
        Self {
            shared,
            logged_in,
            input: Vec::new(),
            in_quote: false,
            escaped: false,
            overflow: false,
        }
    }

    /// Feeds received bytes; every command ended by an unquoted `;` is executed.
    fn feed(&mut self, bytes: &[u8]) -> Vec<Action> {
        let mut actions = Vec::new();
        for &byte in bytes {
            if self.escaped {
                self.escaped = false;
            } else if self.in_quote && byte == b'\\' {
                self.escaped = true;
            } else if byte == b'"' {
                self.in_quote = !self.in_quote;
            } else if !self.in_quote && byte == b';' {
                let raw = std::mem::take(&mut self.input);
                self.in_quote = false;
                if std::mem::take(&mut self.overflow) {
                    actions.extend(self.deny("0", DENY_BAD_SYNTAX, Some("command too long")));
                } else {
                    let text = String::from_utf8_lossy(&raw).into_owned();
                    actions.extend(self.command(&text));
                }
                continue;
            }
            if self.overflow {
                continue;
            }
            if self.input.len() >= MAX_COMMAND {
                self.input.clear();
                self.overflow = true;
                continue;
            }
            self.input.push(byte);
        }
        actions
    }

    fn deny(&self, ctag: &str, code: &str, comment: Option<&str>) -> Vec<Action> {
        let mut text = header(&self.shared.config.tid);
        text.push_str(&format!("M  {} DENY\r\n   {code}\r\n", safe_token(ctag)));
        if let Some(comment) = comment {
            text.push_str(&format!("   /* {} */\r\n", safe_comment(comment)));
        }
        text.push_str(";\r\n");
        vec![Action::Send(text.into_bytes())]
    }

    fn complete(&self, ctag: &str, lines: &[String]) -> String {
        let mut text = header(&self.shared.config.tid);
        text.push_str(&format!("M  {} COMPLD\r\n", safe_token(ctag)));
        for line in lines {
            text.push_str(&format!("   \"{}\"\r\n", escape_quoted(line)));
        }
        text.push_str(";\r\n");
        text
    }

    /// Writes the journal entry; the login password never reaches it.
    fn journal(&self, command: &Command, text: &str) {
        let mut entry: String = text
            .trim()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(MAX_JOURNAL_ENTRY)
            .collect();
        if command.verb == "ACT-USER" {
            // The password is the parameter block of the login.
            let kept: Vec<String> = split_unquoted(&entry, ':').into_iter().take(6).collect();
            entry = format!("{}:********", kept.join(":"));
        }
        let password = &self.shared.config.password;
        if !password.is_empty() {
            entry = entry.replace(password.as_str(), "********");
        }
        let mut state = lock(&self.shared.state);
        if state.journal.len() >= MAX_ENTRIES {
            state.journal.remove(0);
        }
        state.journal.push(entry);
    }

    fn command(&mut self, text: &str) -> Vec<Action> {
        let command = Command::parse(text);
        self.journal(&command, text);
        let fault = lock(&self.shared.state).faults.pop_front();
        let ctag = command.ctag.clone();
        let (outcome, close) = match fault {
            Some(SimulatedFailure::Deny { code, comment }) => {
                return self.deny(&ctag, &code, comment.as_deref());
            }
            Some(SimulatedFailure::InvalidFrame) => {
                // A response header without CTAG: no decoder can match it with a command.
                let mut frame = header(&self.shared.config.tid);
                frame.push_str("M  COMPLD\r\n;\r\n");
                return vec![Action::Send(frame.into_bytes())];
            }
            other => {
                let (outcome, close) = self.execute(&command);
                match other {
                    Some(SimulatedFailure::SessionCut) => {
                        // Half of the answer, then the cut.
                        // Cut on bytes: the text may hold multi-byte characters.
                        let mut cut = outcome.into_bytes();
                        cut.truncate(cut.len() / 2);
                        return vec![Action::Send(cut), Action::Close];
                    }
                    Some(SimulatedFailure::TerminatorDelay { duration }) => {
                        let body = outcome.trim_end().trim_end_matches(';').to_owned();
                        return vec![
                            Action::Send(body.into_bytes()),
                            Action::Sleep(duration),
                            Action::Send(b";\r\n".to_vec()),
                        ];
                    }
                    _ => (outcome, close),
                }
            }
        };
        let mut actions = vec![Action::Send(outcome.into_bytes())];
        if close {
            actions.push(Action::Close);
        }
        actions
    }

    /// Executes a command; returns the whole answer text and whether the channel must close.
    fn execute(&self, command: &Command) -> (String, bool) {
        let deny = |code: &str| self.deny_text(&command.ctag, code);
        if command.ctag.is_empty() {
            return (deny(DENY_BAD_SYNTAX), false);
        }
        if !command.tid.is_empty() && command.tid != self.shared.config.tid {
            return (deny(DENY_BAD_TID), false);
        }
        if command.verb == "ACT-USER" {
            let config = &self.shared.config;
            let password = unquote(&command.params);
            if command.aid == config.username && password == config.password {
                self.logged_in.store(true, Ordering::Release);
                return (self.complete(&command.ctag, &[]), false);
            }
            return (deny(DENY_BAD_CREDENTIALS), false);
        }
        if !self.logged_in.load(Ordering::Acquire) {
            return (deny(DENY_NOT_LOGGED_IN), false);
        }
        if command.verb == "CANC-USER" {
            self.logged_in.store(false, Ordering::Release);
            return (self.complete(&command.ctag, &[]), true);
        }
        let Some((action, module)) = command.verb.split_once('-') else {
            return (deny(DENY_UNKNOWN_VERB), false);
        };
        if module.is_empty() {
            return (deny(DENY_UNKNOWN_VERB), false);
        }
        let key = format!("RTRV-{module}:{}", command.aid);
        let mut state = lock(&self.shared.state);
        match action {
            "RTRV" => {
                if command.aid.is_empty() {
                    let prefix = format!("RTRV-{module}:");
                    let lines: Vec<String> = state
                        .inventory
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .flat_map(|(_, lines)| lines.iter().cloned())
                        .collect();
                    drop(state);
                    return (self.complete(&command.ctag, &lines), false);
                }
                match state.inventory.get(&key).cloned() {
                    Some(lines) => {
                        drop(state);
                        (self.complete(&command.ctag, &lines), false)
                    }
                    None => (deny(DENY_UNKNOWN_ENTITY), false),
                }
            }
            "ENT" | "ED" | "DLT" => {
                if command.aid.is_empty() {
                    return (deny(DENY_BAD_SYNTAX), false);
                }
                let exists = state.inventory.contains_key(&key);
                let line = if command.params.trim().is_empty() {
                    command.aid.clone()
                } else {
                    format!("{},{}", command.aid, command.params.trim())
                };
                let code = match action {
                    "ENT" if exists => Some(DENY_ENTITY_EXISTS),
                    "ENT" if state.inventory.len() >= MAX_ENTRIES => Some(DENY_BAD_SYNTAX),
                    "ENT" => {
                        state.inventory.insert(key, vec![line]);
                        None
                    }
                    "ED" if exists => {
                        state.inventory.insert(key, vec![line]);
                        None
                    }
                    "DLT" if exists => {
                        state.inventory.remove(&key);
                        None
                    }
                    _ => Some(DENY_UNKNOWN_ENTITY),
                };
                drop(state);
                match code {
                    Some(code) => (deny(code), false),
                    None => (self.complete(&command.ctag, &[]), false),
                }
            }
            _ => (deny(DENY_UNKNOWN_VERB), false),
        }
    }

    fn deny_text(&self, ctag: &str, code: &str) -> String {
        let mut actions = self.deny(ctag, code, None);
        match actions.pop() {
            Some(Action::Send(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
            _ => String::new(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------------------------

async fn accept_loop(
    shared: Arc<Shared>,
    listener: TcpListener,
    ssh: Arc<ConfigSsh>,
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
                connections.spawn(serve_ssh(
                    Arc::clone(&shared),
                    Arc::clone(&ssh),
                    socket,
                    stopping.clone(),
                ));
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    drop(listener);
    let waiting = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(STOP_GRACE, waiting).await;
    connections.abort_all();
}

async fn serve_ssh(
    shared: Arc<Shared>,
    config: Arc<ConfigSsh>,
    socket: TcpStream,
    mut stopping: watch::Receiver<bool>,
) {
    let connection = shared.next_connection.fetch_add(1, Ordering::Relaxed);
    let handler = SshHandler {
        shared,
        connection,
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
    connection: u64,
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

    fn unsubscribe(&self, channel: Option<ChannelId>) {
        lock(&self.shared.state)
            .subscribers
            .retain(|s| s.connection != self.connection || channel.is_some_and(|c| c != s.channel));
    }
}

impl Drop for SshHandler {
    fn drop(&mut self) {
        self.unsubscribe(None);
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
        _channel: Channel<Msg>,
        response: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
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
        let logged_in = Arc::new(AtomicBool::new(false));
        lock(&self.shared.state).subscribers.push(Subscriber {
            connection: self.connection,
            channel,
            handle: session.handle(),
            logged_in: Arc::clone(&logged_in),
        });
        self.engines
            .insert(channel, Engine::new(Arc::clone(&self.shared), logged_in));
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
        let Some(engine) = self.engines.get_mut(&channel) else {
            return Ok(());
        };
        let actions = engine.feed(data);
        if Self::apply(session, channel, actions).await? {
            self.engines.remove(&channel);
            self.unsubscribe(Some(channel));
        }
        Ok(())
    }
}
