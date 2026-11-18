//! Acceptance tests of the Telnet transport and of the CLI simulator (WP1125T, contract WP1101 section 9).
//!
//! Everything is invented: user names, prompts (`router#`), commands (`show version`...) and device
//! texts. No vendor syntax. Local loopback only. Passwords are random per run.
//!
//! The transport tests talk to a small fake Telnet server written in this file (std threads), so the
//! bytes on the wire are fully controlled. The simulator tests talk to `nos_testkit::sim_cli::SimCli`
//! with a raw Telnet client (and a `russh` client for SSH).
//!
//! Choices made by these tests where the specification leaves room (see the report):
//! - `TelnetTransport::connect` performs the login (user, then password, each only after its prompt)
//!   and **consumes the banner and the first prompt** that follow the password; the first `read`
//!   afterwards only sees data sent later. A refused login gives `AuthenticationDenied`;
//! - the transport answers `DO x` with `WONT x` and `WILL x` with `DONT x` for every option except
//!   SUPPRESS-GO-AHEAD (3), which it accepts in both directions (`WILL 3` and `DO 3`);
//! - on the wire, `\n` written by the caller becomes CR LF; received CR LF becomes `\n`, CR NUL
//!   becomes a bare `\r`, and a doubled 0xFF becomes one 0xFF (and the reverse when writing);
//! - the simulator starts in user mode (`router>`, the configured prompt with the final `#` replaced
//!   by `>`); `enable` gives the privileged mode (`router#`), `configure terminal` the configuration
//!   mode (`router(config)#`), `end` / `exit` go back, `disable` returns to user mode;
//! - the secondary (enable) password is given as the reserved `show_outputs` key `!enable-password`;
//! - `show running-config` prints the configuration lines; in configuration mode every line is added to
//!   it and `no <line>` removes it; unknown commands answer `% Invalid input`; with pagination, the
//!   output is cut in pages of `page_size` lines followed by the pagination prompt, and the next page
//!   is sent when the client sends any byte;
//! - the Telnet simulator asks `login:` then `Password:`; its journal never holds a password.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_transport::Secret;
use nos_connect::plugin_cli::{
    CliSessionRules, PlanCli, SessionCli, SupervisedCliSession, TransportCli,
};
use nos_connect::telnet_transport::{TelnetConfig, TelnetTransport};
use nos_testkit::sim_cli::{SimCli, SimCliConfig, SimCliTransportMode, SimulatedFailure};
use russh::keys::{HashAlg, PublicKeyOrCertificate};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const SGA: u8 = 3;
const UNKNOWN_A: u8 = 99;
const UNKNOWN_B: u8 = 98;

// ---------------------------------------------------------------------------------------------
// Tools: random secrets, Telnet decoding
// ---------------------------------------------------------------------------------------------

fn random_secret(label: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let h = RandomState::new().hash_one((label, n));
    format!("pw-{h:016x}")
}

/// Decodes one step of the Telnet byte stream starting at `i`: appends application data to `out`
/// and returns the next index, or `None` if the sequence at `i` is incomplete.
fn decode_step(raw: &[u8], i: usize, out: &mut Vec<u8>) -> Option<usize> {
    let b = *raw.get(i)?;
    if b != IAC {
        out.push(b);
        return Some(i + 1);
    }
    let cmd = *raw.get(i + 1)?;
    match cmd {
        IAC => {
            out.push(IAC);
            Some(i + 2)
        }
        WILL..=DONT => {
            raw.get(i + 2)?;
            Some(i + 3)
        }
        SB => {
            let mut j = i + 2;
            loop {
                if *raw.get(j)? == IAC && *raw.get(j + 1)? == SE {
                    return Some(j + 2);
                }
                j += 1;
            }
        }
        _ => Some(i + 2),
    }
}

/// Application data of a raw Telnet byte stream (negotiations removed, doubled 0xFF merged).
fn decode_all(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(next) = decode_step(raw, i, &mut out) {
        i = next;
    }
    out
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ---------------------------------------------------------------------------------------------
// Fake Telnet server (transport tests)
// ---------------------------------------------------------------------------------------------

struct Wire {
    stream: TcpStream,
    raw: Vec<u8>,
    consumed: usize,
    eof: bool,
}

impl Wire {
    fn send(&mut self, bytes: &[u8]) -> Res<()> {
        self.stream.write_all(bytes)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Reads once, waiting at most `ms` milliseconds. `Ok(false)` on timeout or end of stream.
    fn poll(&mut self, ms: u64) -> Res<bool> {
        self.stream
            .set_read_timeout(Some(Duration::from_millis(ms.max(1))))?;
        let mut buf = [0u8; 4096];
        match self.stream.read(&mut buf) {
            Ok(0) => {
                self.eof = true;
                Ok(false)
            }
            Ok(n) => {
                self.raw.extend_from_slice(&buf[..n]);
                Ok(true)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Next line of application data, terminator included.
    fn read_line(&mut self) -> Res<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let data = decode_all(&self.raw);
            let rest = data.get(self.consumed..).unwrap_or(&[]);
            if let Some(pos) = rest.iter().position(|b| *b == b'\n') {
                let line = rest[..=pos].to_vec();
                self.consumed += pos + 1;
                return Ok(line);
            }
            if self.eof || Instant::now() > deadline {
                return Err("fake server: no line received".into());
            }
            self.poll(100)?;
        }
    }

    fn read_text_line(&mut self) -> Res<String> {
        let line = self.read_line()?;
        Ok(text_of(&line)
            .trim_end_matches(['\r', '\n', '\0'])
            .to_owned())
    }

    /// True if application data arrived that no `read_line` consumed yet.
    fn has_unread_data(&self) -> bool {
        decode_all(&self.raw).len() > self.consumed
    }

    /// Reads until the peer closes or `ms` milliseconds pass (keeps the socket open meanwhile).
    fn wait_for_close(&mut self, ms: u64) {
        let deadline = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < deadline {
            match self.poll(100) {
                Ok(true) => {}
                Ok(false) => {
                    // timeout or end of stream: an end of stream is detected by a peek of 0 bytes
                    let mut b = [0u8; 1];
                    if let Ok(0) = self.stream.peek(&mut b) {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }

    fn close(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

type ServerHandle = JoinHandle<Result<Wire, String>>;

fn serve<F>(script: F) -> Res<(SocketAddr, ServerHandle)>
where
    F: FnOnce(&mut Wire) -> Res<()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        let mut wire = Wire {
            stream,
            raw: Vec::new(),
            consumed: 0,
            eof: false,
        };
        script(&mut wire).map_err(|e| e.to_string())?;
        Ok(wire)
    });
    Ok((addr, handle))
}

fn finish(handle: ServerHandle) -> Res<Wire> {
    let joined = handle.join().map_err(|_| "fake server thread panicked")?;
    Ok(joined?)
}

/// Standard login dialog: `prelude`, `login:`, user line, `Password:`, password line, banner, prompt.
/// The password prompt is only sent after the user line, and nothing may arrive before it.
fn serve_login(w: &mut Wire, prelude: &[u8], user: &str, pw: &str) -> Res<()> {
    let mut first = prelude.to_vec();
    first.extend_from_slice(b"\r\nlogin: ");
    w.send(&first)?;
    let got_user = w.read_text_line()?;
    if got_user != user {
        return Err(format!("unexpected user line {got_user:?}").into());
    }
    w.send(b"Password: ")?;
    w.poll(150)?;
    if w.has_unread_data() {
        return Err("the client sent data before the password prompt".into());
    }
    let got_pw = w.read_text_line()?;
    if got_pw != pw {
        return Err("unexpected password line".into());
    }
    w.send(b"\r\nWelcome to the example device\r\nrouter#")?;
    Ok(())
}

fn config_for(addr: SocketAddr, user: &str, pw: &str) -> TelnetConfig {
    TelnetConfig {
        host: addr.ip().to_string(),
        port: addr.port(),
        allow_telnet: true,
        username: Some(user.to_owned()),
        password: Some(Secret::new(pw.to_owned())),
        connect_timeout: Duration::from_secs(5),
    }
}

/// Reads from the transport until `needle` has been received (timeouts of one poll are ignored).
fn read_until(t: &mut dyn TransportCli, needle: &[u8], total: Duration) -> Res<Vec<u8>> {
    let deadline = Instant::now() + total;
    let mut accumulator = Vec::new();
    while Instant::now() < deadline {
        match t.read(Duration::from_millis(200)) {
            Ok(bytes) => accumulator.extend_from_slice(&bytes),
            Err(ConnectionError::TimeoutExceeded { .. }) => {}
            Err(e) => return Err(e.into()),
        }
        if contains_bytes(&accumulator, needle) {
            return Ok(accumulator);
        }
    }
    Err(format!("marker not received, got {:?}", text_of(&accumulator)).into())
}

// ---------------------------------------------------------------------------------------------
// Transport tests
// ---------------------------------------------------------------------------------------------

#[test]
fn tel_negotiation_refuses_unknown_options_and_accepts_suppress_go_ahead() -> Res<()> {
    // exigence: NSO-DEVICE-ARBRE-11
    let (user, pw) = ("alice", random_secret("neg"));
    let pw_srv = pw.clone();
    let prelude = [
        IAC, DO, UNKNOWN_A, IAC, WILL, UNKNOWN_B, IAC, WILL, SGA, IAC, DO, SGA,
    ];
    let (addr, server) = serve(move |w| {
        serve_login(w, &prelude, user, &pw_srv)?;
        w.wait_for_close(2000);
        Ok(())
    })?;
    let transport = TelnetTransport::connect(config_for(addr, user, &pw))?;
    drop(transport);
    let wire = finish(server)?;
    let raw = &wire.raw;
    assert!(
        contains_bytes(raw, &[IAC, WONT, UNKNOWN_A]),
        "DO <unknown> must be answered by WONT"
    );
    assert!(
        contains_bytes(raw, &[IAC, DONT, UNKNOWN_B]),
        "WILL <unknown> must be answered by DONT"
    );
    assert!(
        contains_bytes(raw, &[IAC, DO, SGA]),
        "WILL SUPPRESS-GO-AHEAD must be accepted with DO"
    );
    assert!(
        contains_bytes(raw, &[IAC, WILL, SGA]),
        "DO SUPPRESS-GO-AHEAD must be accepted with WILL"
    );
    assert!(!contains_bytes(raw, &[IAC, WILL, UNKNOWN_A]));
    assert!(!contains_bytes(raw, &[IAC, DO, UNKNOWN_B]));
    Ok(())
}

#[test]
fn tel_iac_byte_is_escaped_in_both_directions() -> Res<()> {
    // exigence: NSO-DEVICE-ARBRE-11
    let (user, pw) = ("alice", random_secret("iac"));
    let pw_srv = pw.clone();
    let (addr, server) = serve(move |w| {
        serve_login(w, &[], user, &pw_srv)?;
        w.read_line()?;
        w.send(&[0x61, IAC, IAC, 0x62, b'\r', b'\n', b'E', b'N', b'D'])?;
        w.wait_for_close(2000);
        Ok(())
    })?;
    let mut transport = TelnetTransport::connect(config_for(addr, user, &pw))?;
    transport.write(&[0x41, IAC, 0x42, b'\n'])?;
    let received = read_until(&mut transport, b"END", Duration::from_secs(5))?;
    drop(transport);
    let wire = finish(server)?;
    assert!(
        contains_bytes(&wire.raw, &[0x41, IAC, IAC, 0x42, 0x0D, 0x0A]),
        "a 0xFF data byte must be doubled when sent"
    );
    assert!(
        contains_bytes(&received, &[0x61, IAC, 0x62]),
        "a doubled 0xFF must be read as one data byte"
    );
    assert!(!contains_bytes(&received, &[IAC, IAC]));
    Ok(())
}

#[test]
fn tel_login_flow_sends_user_then_password_then_waits_for_the_prompt() -> Res<()> {
    // exigence: NSO-DEVICE-AUTHGROUP-01
    let (user, pw) = ("operator", random_secret("login"));
    let pw_srv = pw.clone();
    let (addr, server) = serve(move |w| {
        // serve_login fails if the password arrives before its prompt or the lines are wrong
        serve_login(w, &[], user, &pw_srv)?;
        let cmd = w.read_text_line()?;
        if cmd != "show version" {
            return Err(format!("unexpected command {cmd:?}").into());
        }
        w.send(b"Example OS 1.0\r\nrouter#")?;
        w.wait_for_close(2000);
        Ok(())
    })?;
    let mut transport = TelnetTransport::connect(config_for(addr, user, &pw))?;
    transport.write(b"show version\n")?;
    let received = read_until(&mut transport, b"router#", Duration::from_secs(5))?;
    assert!(text_of(&received).contains("Example OS 1.0"));
    drop(transport);
    finish(server)?;
    Ok(())
}

#[test]
fn tel_wrong_password_gives_auth_failed_without_the_password_in_the_text() -> Res<()> {
    // exigence: BRIEF-SEC-5
    let (user, pw) = ("alice", random_secret("wrong"));
    let (addr, server) = serve(move |w| {
        w.send(b"\r\nlogin: ")?;
        w.read_line()?;
        w.send(b"Password: ")?;
        w.read_line()?;
        w.send(b"\r\nLogin incorrect\r\nlogin: ")?;
        w.wait_for_close(1500);
        w.close();
        Ok(())
    })?;
    let config = config_for(addr, user, &pw);
    let debug_config = format!("{config:?}");
    let err = TelnetTransport::connect(config)
        .err()
        .ok_or("a wrong password must be refused")?;
    assert!(
        matches!(err, ConnectionError::AuthenticationDenied { .. }),
        "got {err:?}"
    );
    assert!(!err.to_string().contains(&pw));
    assert!(!format!("{err:?}").contains(&pw));
    assert!(!debug_config.contains(&pw));
    finish(server)?;
    Ok(())
}

#[test]
fn tel_line_endings_cr_lf_and_cr_nul_are_normalized() -> Res<()> {
    // exigence: NSO-DEVICE-ARBRE-11
    let (user, pw) = ("alice", random_secret("eol"));
    let pw_srv = pw.clone();
    let (addr, server) = serve(move |w| {
        serve_login(w, &[], user, &pw_srv)?;
        let line = w.read_line()?;
        if line != b"ok\r\n" {
            return Err(format!("expected CR LF on the wire, got {line:?}").into());
        }
        w.send(b"a\r\nb\r\0c\r\nEND")?;
        w.wait_for_close(2000);
        Ok(())
    })?;
    let mut transport = TelnetTransport::connect(config_for(addr, user, &pw))?;
    transport.write(b"ok\n")?;
    let received = read_until(&mut transport, b"END", Duration::from_secs(5))?;
    assert!(
        contains_bytes(&received, b"a\nb\rc\n"),
        "got {:?}",
        text_of(&received)
    );
    assert!(!contains_bytes(&received, b"\r\n"));
    assert!(!received.contains(&0u8));
    drop(transport);
    finish(server)?;
    Ok(())
}

#[test]
fn tel_prompt_is_matched_on_the_last_complete_line_only() -> Res<()> {
    // exigence: NSO-DEVICE-ARBRE-11
    let (user, pw) = ("alice", random_secret("prompt"));
    let pw_srv = pw.clone();
    let (addr, server) = serve(move |w| {
        serve_login(w, &[], user, &pw_srv)?;
        w.read_line()?;
        w.send(b"the text router# appears mid line\r\nmore text\r\n")?;
        std::thread::sleep(Duration::from_millis(300));
        w.send(b"final\r\nrouter#")?;
        w.wait_for_close(2000);
        Ok(())
    })?;
    let transport = TelnetTransport::connect(config_for(addr, user, &pw))?;
    let mut rules = CliSessionRules::by_default("router#");
    rules.command_timeout = Duration::from_secs(5);
    let mut session = SupervisedCliSession::new_value(Box::new(transport), rules);
    let output = session.send_line("show text")?;
    assert!(
        output.contains("more text"),
        "stopped too early: {output:?}"
    );
    assert!(output.contains("final"), "stopped too early: {output:?}");
    drop(session);
    finish(server)?;
    Ok(())
}

#[test]
fn tel_output_limit_and_timeouts_are_typed_errors() -> Res<()> {
    // exigence: BRIEF-SEC-1
    // (a) no banner at all: the connection attempt ends with TimeoutExceeded
    let (addr, server) = serve(move |w| {
        w.wait_for_close(1500);
        Ok(())
    })?;
    let mut config = config_for(addr, "alice", &random_secret("timeout"));
    config.connect_timeout = Duration::from_millis(300);
    let err = TelnetTransport::connect(config)
        .err()
        .ok_or("a silent server must end in a timeout")?;
    assert!(
        matches!(err, ConnectionError::TimeoutExceeded { .. }),
        "got {err:?}"
    );
    finish(server)?;

    // (b) silence after login: read gives TimeoutExceeded
    let (user, pw) = ("alice", random_secret("limit"));
    let pw_srv = pw.clone();
    let (addr, server) = serve(move |w| {
        serve_login(w, &[], user, &pw_srv)?;
        w.wait_for_close(1500);
        Ok(())
    })?;
    let mut transport = TelnetTransport::connect(config_for(addr, user, &pw))?;
    let err = transport
        .read(Duration::from_millis(200))
        .err()
        .ok_or("a silent device must end in a timeout")?;
    assert!(
        matches!(err, ConnectionError::TimeoutExceeded { .. }),
        "got {err:?}"
    );
    drop(transport);
    finish(server)?;

    // (c) too much output without prompt: typed error, session no longer usable
    let pw2 = random_secret("limit2");
    let pw2_srv = pw2.clone();
    let (addr, server) = serve(move |w| {
        serve_login(w, &[], user, &pw2_srv)?;
        w.read_line()?;
        let _ = w.send(&vec![b'x'; 8192]);
        w.wait_for_close(1500);
        Ok(())
    })?;
    let transport = TelnetTransport::connect(config_for(addr, user, &pw2))?;
    let mut rules = CliSessionRules::by_default("router#");
    rules.max_output_size = 1024;
    rules.command_timeout = Duration::from_secs(3);
    let mut session = SupervisedCliSession::new_value(Box::new(transport), rules);
    let err = session
        .send_line("show big")
        .err()
        .ok_or("an oversized output must be refused")?;
    assert!(
        matches!(
            err,
            ConnectionError::PluginCliError { .. } | ConnectionError::TimeoutExceeded { .. }
        ),
        "got {err:?}"
    );
    assert!(!session.is_usable());
    drop(session);
    finish(server)?;
    Ok(())
}

#[test]
fn tel_connection_closed_midway_gives_session_closed() -> Res<()> {
    // exigence: BRIEF-TEST-6
    let (user, pw) = ("alice", random_secret("close"));
    let pw_srv = pw.clone();
    let (addr, server) = serve(move |w| {
        serve_login(w, &[], user, &pw_srv)?;
        w.read_line()?;
        w.send(b"partial outp")?;
        w.close();
        Ok(())
    })?;
    let transport = TelnetTransport::connect(config_for(addr, user, &pw))?;
    let mut rules = CliSessionRules::by_default("router#");
    rules.command_timeout = Duration::from_secs(5);
    let mut session = SupervisedCliSession::new_value(Box::new(transport), rules);
    let err = session
        .send_line("show version")
        .err()
        .ok_or("a cut connection must be an error")?;
    assert_eq!(err, ConnectionError::ClosedSession);
    assert!(!session.is_usable());
    finish(server)?;
    Ok(())
}

#[test]
fn tel_plain_text_telnet_is_refused_unless_the_profile_allows_it() -> Res<()> {
    // exigence: BRIEF-SEC-1
    let (user, pw) = ("alice", random_secret("optin"));

    // (a) refused by default: clear error, no connection attempt at all
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let mut config = config_for(addr, user, &pw);
    config.allow_telnet = false;
    let err = TelnetTransport::connect(config)
        .err()
        .ok_or("Telnet must be refused without allow_telnet")?;
    assert!(
        matches!(err, ConnectionError::UnsupportedTransport { .. }),
        "got {err:?}"
    );
    assert!(!err.to_string().contains(&pw));
    let attempt = listener.accept();
    assert!(
        matches!(&attempt, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "no connection may be opened when Telnet is not allowed"
    );
    assert!(!TelnetConfig::default().allow_telnet);

    // (b) allowed: works, with exactly one warning logged and no secret in the log
    let pw_srv = pw.clone();
    let (addr, server) = serve(move |w| {
        serve_login(w, &[], user, &pw_srv)?;
        w.wait_for_close(2000);
        Ok(())
    })?;
    let buffer = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writer = LogBuf(buffer.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let config = config_for(addr, user, &pw);
    let connected =
        tracing::subscriber::with_default(subscriber, || TelnetTransport::connect(config));
    let transport = connected?;
    drop(transport);
    finish(server)?;
    let logged = String::from_utf8_lossy(&buffer.lock().map_err(|_| "log lock")?).into_owned();
    let warnings = logged.lines().filter(|l| l.contains("WARN")).count();
    assert_eq!(warnings, 1, "one cleartext warning expected, log: {logged}");
    assert!(!logged.contains(&pw));
    Ok(())
}

#[derive(Clone)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut inner) = self.0.lock() {
            inner.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn tel_telnet_session_implements_the_cli_transport_trait() -> Res<()> {
    // exigence: NSO-DEVICE-ARBRE-11
    let (user, pw) = ("alice", random_secret("trait"));
    let pw_srv = pw.clone();
    let (addr, server) = serve(move |w| {
        serve_login(w, &[], user, &pw_srv)?;
        // every accepted line is answered with the prompt alone; the lines are recorded in the wire
        loop {
            match w.read_line() {
                Ok(_) => w.send(b"router#")?,
                Err(_) => return Ok(()),
            }
        }
    })?;
    let transport = TelnetTransport::connect(config_for(addr, user, &pw))?;
    let boxed: Box<dyn TransportCli> = Box::new(transport);
    let mut rules = CliSessionRules::by_default("router#");
    rules.command_timeout = Duration::from_secs(5);
    let mut session = SupervisedCliSession::new_value(boxed, rules);
    session.impose_plan(PlanCli {
        enter: vec!["configure terminal".to_owned()],
        commands: vec!["hostname alpha".to_owned()],
        validate: Vec::new(),
        exit: vec!["end".to_owned()],
    })?;
    // off-plan line, control characters: refused before anything is sent
    for bad in [
        "hostname beta",
        "configure terminal\nreload",
        "x\u{1b}y",
        "a\0b",
    ] {
        let err = session
            .send_line(bad)
            .err()
            .ok_or("an off-plan or control line must be refused")?;
        assert!(
            matches!(err, ConnectionError::DeniedOperation { .. }),
            "got {err:?} for {bad:?}"
        );
    }
    // a refusal makes the session unusable: a new session is needed for the plan lines
    assert!(!session.is_usable());
    drop(session);

    let pw2 = random_secret("trait2");
    let (addr2, server2) = serve({
        let pw2 = pw2.clone();
        move |w| {
            serve_login(w, &[], user, &pw2)?;
            loop {
                match w.read_line() {
                    Ok(_) => w.send(b"router#")?,
                    Err(_) => return Ok(()),
                }
            }
        }
    })?;
    let transport = TelnetTransport::connect(config_for(addr2, user, &pw2))?;
    let mut rules = CliSessionRules::by_default("router#");
    rules.command_timeout = Duration::from_secs(5);
    let mut session = SupervisedCliSession::new_value(Box::new(transport), rules);
    session.impose_plan(PlanCli {
        enter: vec!["configure terminal".to_owned()],
        commands: vec!["hostname alpha".to_owned()],
        validate: Vec::new(),
        exit: vec!["end".to_owned()],
    })?;
    session.send_line("configure terminal")?;
    session.send_line("hostname alpha")?;
    session.send_line("end")?;
    assert_eq!(
        session.log(),
        ["configure terminal", "hostname alpha", "end"]
    );
    drop(session);
    let wire = finish(server2)?;
    let sent = text_of(&decode_all(&wire.raw));
    assert_eq!(
        sent.lines().skip(2).collect::<Vec<_>>(),
        ["configure terminal", "hostname alpha", "end"],
        "only the plan lines may reach the device, in order"
    );
    let first = finish(server)?;
    let first_sent = text_of(&decode_all(&first.raw));
    assert_eq!(first_sent.lines().count(), 2, "no refused line may be sent");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Simulator tools
// ---------------------------------------------------------------------------------------------

fn runtime() -> Res<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?)
}

fn sim_config(mode: SimCliTransportMode, user: &str, pw: &str) -> SimCliConfig {
    let mut show_outputs = BTreeMap::new();
    show_outputs.insert(
        "show version".to_owned(),
        "Example OS 1.0\nuptime 5 days".to_owned(),
    );
    SimCliConfig {
        name: "sim-test".to_owned(),
        mode,
        prompt: "router#".to_owned(),
        show_outputs,
        username: user.to_owned(),
        password: pw.to_owned(),
        ..SimCliConfig::default()
    }
}

/// Raw Telnet client for the simulator: decodes negotiations, never answers them.
struct Raw {
    stream: TcpStream,
    raw: Vec<u8>,
    decoded_to: usize,
    pending: Vec<u8>,
    eof: bool,
}

impl Raw {
    fn connect(addr: SocketAddr) -> Res<Raw> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        Ok(Raw {
            stream,
            raw: Vec::new(),
            decoded_to: 0,
            pending: Vec::new(),
            eof: false,
        })
    }

    fn pump(&mut self, ms: u64) -> Res<()> {
        self.stream
            .set_read_timeout(Some(Duration::from_millis(ms.max(1))))?;
        let mut buf = [0u8; 4096];
        match self.stream.read(&mut buf) {
            Ok(0) => self.eof = true,
            Ok(n) => self.raw.extend_from_slice(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => self.eof = true,
        }
        let mut out = Vec::new();
        let mut i = self.decoded_to;
        while let Some(next) = decode_step(&self.raw, i, &mut out) {
            i = next;
        }
        self.decoded_to = i;
        self.pending.extend(out);
        Ok(())
    }

    /// Text up to and including `needle`, or `None` after `total` (or at end of stream).
    fn try_read_until(&mut self, needle: &str, total: Duration) -> Res<Option<String>> {
        let deadline = Instant::now() + total;
        loop {
            let text = text_of(&self.pending)
                .replace("\r\n", "\n")
                .replace('\0', "");
            if let Some(pos) = text.find(needle) {
                let end = pos + needle.len();
                let head = text[..end].to_owned();
                // consume the matching bytes (decoded text and pending bytes only differ by CR / NUL)
                let tail = text[end..].to_owned();
                self.pending = tail.into_bytes();
                return Ok(Some(head));
            }
            if self.eof || Instant::now() > deadline {
                return Ok(None);
            }
            self.pump(100)?;
        }
    }

    fn read_until(&mut self, needle: &str) -> Res<String> {
        self.try_read_until(needle, Duration::from_secs(5))?
            .ok_or_else(|| {
                format!(
                    "marker {needle:?} not received (eof={}), got {:?}",
                    self.eof,
                    text_of(&self.pending)
                )
                .into()
            })
    }

    fn send_line(&mut self, line: &str) -> Res<()> {
        self.stream.write_all(format!("{line}\r\n").as_bytes())?;
        self.stream.flush()?;
        Ok(())
    }

    fn login(&mut self, user: &str, pw: &str) -> Res<()> {
        self.read_until("login:")?;
        self.send_line(user)?;
        self.read_until("Password:")?;
        self.send_line(pw)?;
        self.read_until("router>")?;
        Ok(())
    }

    /// Sends a command and returns the text received up to the next `prompt`.
    fn run(&mut self, line: &str, prompt: &str) -> Res<String> {
        self.send_line(line)?;
        self.read_until(prompt)
    }
}

async fn start_sim(config: SimCliConfig) -> Res<nos_testkit::sim_cli::SimCliHandle> {
    Ok(SimCli::start(config).await?)
}

// ---------------------------------------------------------------------------------------------
// Simulator tests
// ---------------------------------------------------------------------------------------------

struct AcceptAny {
    fingerprint: Arc<Mutex<String>>,
}

impl russh::client::Handler for AcceptAny {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key
            && let Ok(mut slot) = self.fingerprint.lock()
        {
            *slot = key.fingerprint(HashAlg::Sha256).to_string();
        }
        Ok(true)
    }
}

async fn ssh_read_until(
    channel: &mut russh::Channel<russh::client::Msg>,
    needle: &str,
    accumulator: &mut String,
) -> Res<String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(pos) = accumulator.find(needle) {
            let end = pos + needle.len();
            let head = accumulator[..end].to_owned();
            *accumulator = accumulator[end..].to_owned();
            return Ok(head);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("marker {needle:?} not received, got {accumulator:?}").into());
        }
        match tokio::time::timeout(left, channel.wait()).await {
            Ok(Some(russh::ChannelMsg::Data { data })) => {
                accumulator.push_str(&String::from_utf8_lossy(&data).replace("\r\n", "\n"));
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                return Err(format!("marker {needle:?} not received, got {accumulator:?}").into());
            }
        }
    }
}

#[test]
fn sim_cli_ssh_accepts_a_password_and_serves_scripted_commands() -> Res<()> {
    // exigence: BRIEF-TEST-4
    let rt = runtime()?;
    let (user, pw) = ("admin", random_secret("ssh"));
    let handle = rt.block_on(start_sim(sim_config(SimCliTransportMode::Ssh, user, &pw)))?;
    let addr = handle.address();
    let advertised = handle.host_key_fingerprint().to_owned();
    assert!(advertised.starts_with("SHA256:"), "got {advertised:?}");

    let seen = Arc::new(Mutex::new(String::new()));
    let outcome: Res<()> = rt.block_on(async {
        let config = Arc::new(russh::client::Config::default());
        // wrong password: refused
        let mut bad = russh::client::connect(
            config.clone(),
            addr,
            AcceptAny {
                fingerprint: seen.clone(),
            },
        )
        .await?;
        let refused = bad
            .authenticate_password(user, random_secret("other"))
            .await?;
        assert!(!refused.success(), "a wrong password must be refused");

        // right password: shell, scripted command
        let mut session = russh::client::connect(
            config,
            addr,
            AcceptAny {
                fingerprint: seen.clone(),
            },
        )
        .await?;
        let accepted = session.authenticate_password(user, pw.clone()).await?;
        assert!(
            accepted.success(),
            "the configured password must be accepted"
        );
        let mut channel = session.channel_open_session().await?;
        channel.request_shell(true).await?;
        let mut accumulator = String::new();
        ssh_read_until(&mut channel, "router>", &mut accumulator).await?;
        channel.data(&b"enable\n"[..]).await?;
        ssh_read_until(&mut channel, "router#", &mut accumulator).await?;
        channel.data(&b"show version\n"[..]).await?;
        let output = ssh_read_until(&mut channel, "router#", &mut accumulator).await?;
        assert!(output.contains("Example OS 1.0"), "got {output:?}");
        assert!(output.contains("uptime 5 days"), "got {output:?}");
        channel.data(&b"bogus command\n"[..]).await?;
        let output = ssh_read_until(&mut channel, "router#", &mut accumulator).await?;
        assert!(output.contains("% Invalid input"), "got {output:?}");
        Ok(())
    });
    outcome?;
    let presented = seen.lock().map_err(|_| "lock")?.clone();
    assert_eq!(
        presented, advertised,
        "the handle must expose the host key fingerprint"
    );
    rt.block_on(handle.stop());
    Ok(())
}

#[test]
fn sim_cli_emulates_modes_and_paging() -> Res<()> {
    // exigence: BRIEF-TEST-4
    let rt = runtime()?;
    let (user, pw) = ("admin", random_secret("modes"));
    let mut config = sim_config(SimCliTransportMode::Telnet, user, &pw);
    config.pagination_prompt = Some("--More--".to_owned());
    config.page_size = Some(3);
    config.show_outputs.insert(
        "show big".to_owned(),
        (1..=8)
            .map(|n| format!("line{n}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let handle = rt.block_on(start_sim(config))?;
    let mut c = Raw::connect(handle.address())?;
    c.login(user, &pw)?;

    // user mode: configuration is refused
    let refused = c.run("configure terminal", "router>")?;
    assert!(refused.contains('%'), "got {refused:?}");
    // privileged and configuration modes
    c.run("enable", "router#")?;
    c.run("configure terminal", "router(config)#")?;
    c.run("end", "router#")?;
    c.run("configure terminal", "router(config)#")?;
    c.run("exit", "router#")?;
    c.run("disable", "router>")?;
    c.run("enable", "router#")?;

    // pagination: pages of 3 lines, next page on any byte
    c.send_line("show big")?;
    let page1 = c.read_until("--More--")?;
    assert!(
        page1.contains("line1") && page1.contains("line3"),
        "got {page1:?}"
    );
    assert!(!page1.contains("line4"), "got {page1:?}");
    c.stream.write_all(b" ")?;
    let page2 = c.read_until("--More--")?;
    assert!(
        page2.contains("line4") && page2.contains("line6"),
        "got {page2:?}"
    );
    assert!(!page2.contains("line7"), "got {page2:?}");
    c.stream.write_all(b" ")?;
    let page3 = c.read_until("router#")?;
    assert!(
        page3.contains("line7") && page3.contains("line8"),
        "got {page3:?}"
    );
    assert!(!page3.contains("--More--"), "got {page3:?}");

    rt.block_on(handle.stop());
    Ok(())
}

#[test]
fn sim_cli_applies_config_lines_to_an_in_memory_running_config() -> Res<()> {
    // exigence: BRIEF-TEST-4
    let rt = runtime()?;
    let (user, pw) = ("admin", random_secret("config"));
    let handle = rt.block_on(start_sim(sim_config(
        SimCliTransportMode::Telnet,
        user,
        &pw,
    )))?;
    let mut c = Raw::connect(handle.address())?;
    c.login(user, &pw)?;
    c.run("enable", "router#")?;
    c.run("configure terminal", "router(config)#")?;
    c.run("hostname alpha", "router(config)#")?;
    c.run("snmp contact ops-team", "router(config)#")?;
    c.run("end", "router#")?;
    let shown = c.run("show running-config", "router#")?;
    assert!(shown.contains("hostname alpha"), "got {shown:?}");
    assert!(shown.contains("snmp contact ops-team"), "got {shown:?}");
    let held = rt.block_on(handle.config());
    assert!(held.iter().any(|l| l == "hostname alpha"), "got {held:?}");
    assert!(
        held.iter().any(|l| l == "snmp contact ops-team"),
        "got {held:?}"
    );

    // removal with `no <line>`
    c.run("configure terminal", "router(config)#")?;
    c.run("no hostname alpha", "router(config)#")?;
    c.run("end", "router#")?;
    let shown = c.run("show running-config", "router#")?;
    assert!(!shown.contains("hostname alpha"), "got {shown:?}");
    let held = rt.block_on(handle.config());
    assert!(!held.iter().any(|l| l == "hostname alpha"), "got {held:?}");
    assert!(
        held.iter().any(|l| l == "snmp contact ops-team"),
        "got {held:?}"
    );

    // a configuration line sent in privileged mode (outside configuration mode) changes nothing
    let out = c.run("hostname beta", "router#")?;
    assert!(out.contains('%'), "got {out:?}");
    let held = rt.block_on(handle.config());
    assert!(!held.iter().any(|l| l == "hostname beta"), "got {held:?}");

    rt.block_on(handle.stop());
    Ok(())
}

#[test]
fn sim_cli_injected_faults_close_silence_garbage_and_error_output() -> Res<()> {
    // exigence: BRIEF-TEST-6
    let rt = runtime()?;
    let (user, pw) = ("admin", random_secret("faults"));

    // command error: the next command answers the given message, then the device behaves again
    let handle = rt.block_on(start_sim(sim_config(
        SimCliTransportMode::Telnet,
        user,
        &pw,
    )))?;
    let mut c = Raw::connect(handle.address())?;
    c.login(user, &pw)?;
    c.run("enable", "router#")?;
    rt.block_on(handle.inject(SimulatedFailure::CommandError {
        message: "% Simulated failure 17".to_owned(),
    }));
    let failed = c.run("show version", "router#")?;
    assert!(failed.contains("% Simulated failure 17"), "got {failed:?}");
    assert!(!failed.contains("Example OS 1.0"), "got {failed:?}");
    let normal = c.run("show version", "router#")?;
    assert!(normal.contains("Example OS 1.0"), "got {normal:?}");
    rt.block_on(handle.stop());

    // silence: no answer to the next command
    let handle = rt.block_on(start_sim(sim_config(
        SimCliTransportMode::Telnet,
        user,
        &pw,
    )))?;
    let mut c = Raw::connect(handle.address())?;
    c.login(user, &pw)?;
    c.run("enable", "router#")?;
    rt.block_on(handle.inject(SimulatedFailure::Silence {
        duration: Duration::from_secs(3),
    }));
    c.send_line("show version")?;
    let answer = c.try_read_until("router#", Duration::from_millis(500))?;
    assert!(
        answer.is_none(),
        "the device must stay silent, got {answer:?}"
    );
    rt.block_on(handle.stop());

    // abrupt cut: the session is closed before the whole answer is sent
    let handle = rt.block_on(start_sim(sim_config(
        SimCliTransportMode::Telnet,
        user,
        &pw,
    )))?;
    let mut c = Raw::connect(handle.address())?;
    c.login(user, &pw)?;
    c.run("enable", "router#")?;
    rt.block_on(handle.inject(SimulatedFailure::AbruptCut { after_bytes: 4 }));
    c.send_line("show version")?;
    let answer = c.try_read_until("router#", Duration::from_secs(3))?;
    assert!(
        answer.is_none(),
        "the prompt must never arrive, got {answer:?}"
    );
    assert!(c.eof, "the connection must be closed");
    assert!(
        !text_of(&c.pending).contains("uptime 5 days"),
        "the answer must be cut"
    );
    rt.block_on(handle.stop());

    // garbage: ANSI / binary noise in the answer
    let handle = rt.block_on(start_sim(sim_config(
        SimCliTransportMode::Telnet,
        user,
        &pw,
    )))?;
    let mut c = Raw::connect(handle.address())?;
    c.login(user, &pw)?;
    c.run("enable", "router#")?;
    rt.block_on(handle.inject(SimulatedFailure::AnsiNoise));
    let noisy = c.run("show version", "router#")?;
    assert!(
        noisy.contains('\u{1b}'),
        "an ESC byte is expected, got {noisy:?}"
    );
    rt.block_on(handle.stop());
    Ok(())
}

#[test]
fn sim_cli_journal_lists_commands_without_passwords() -> Res<()> {
    // exigence: BRIEF-SEC-5
    let rt = runtime()?;
    let (user, pw) = ("admin", random_secret("journal"));
    let enable_pw = random_secret("journal-enable");
    let mut config = sim_config(SimCliTransportMode::Telnet, user, &pw);
    config
        .show_outputs
        .insert("!enable-password".to_owned(), enable_pw.clone());
    let handle = rt.block_on(start_sim(config))?;
    let mut c = Raw::connect(handle.address())?;
    c.login(user, &pw)?;
    c.send_line("enable")?;
    c.read_until("Password:")?;
    c.send_line(&enable_pw)?;
    c.read_until("router#")?;
    c.run("show version", "router#")?;
    c.run("configure terminal", "router(config)#")?;
    c.run("hostname alpha", "router(config)#")?;
    let journal = rt.block_on(handle.log());
    for expected in [
        "enable",
        "show version",
        "configure terminal",
        "hostname alpha",
    ] {
        assert!(
            journal.iter().any(|l| l == expected),
            "missing {expected:?} in {journal:?}"
        );
    }
    for line in &journal {
        assert!(!line.contains(&pw), "login password in the journal");
        assert!(!line.contains(&enable_pw), "enable password in the journal");
    }
    rt.block_on(handle.stop());
    Ok(())
}

#[test]
fn sim_cli_enable_secondary_password_is_required_when_configured() -> Res<()> {
    // exigence: NSO-DEVICE-AUTHGROUP-07
    let rt = runtime()?;
    let (user, pw) = ("admin", random_secret("enable"));
    let enable_pw = random_secret("enable-secondary");
    let mut config = sim_config(SimCliTransportMode::Telnet, user, &pw);
    config
        .show_outputs
        .insert("!enable-password".to_owned(), enable_pw.clone());
    let handle = rt.block_on(start_sim(config))?;
    let mut c = Raw::connect(handle.address())?;
    c.login(user, &pw)?;

    // wrong secondary password: refused, still in user mode
    c.send_line("enable")?;
    c.read_until("Password:")?;
    c.send_line(&random_secret("enable-wrong"))?;
    let refused = c.read_until("router>")?;
    assert!(refused.contains('%'), "got {refused:?}");
    let blocked = c.run("configure terminal", "router>")?;
    assert!(blocked.contains('%'), "got {blocked:?}");

    // right secondary password: privileged mode
    c.send_line("enable")?;
    c.read_until("Password:")?;
    c.send_line(&enable_pw)?;
    c.read_until("router#")?;
    c.run("configure terminal", "router(config)#")?;
    rt.block_on(handle.stop());
    Ok(())
}
