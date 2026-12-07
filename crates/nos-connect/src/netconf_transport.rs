//! NETCONF transport over SSH (RFC 6242): message splitting, SSH session, secrets.
//!
//! This module does not know the content of NETCONF messages (that is the role of
//! `netconf_client`). It does three things:
//!
//! 1. **Split** a byte stream into complete messages, according to
//!    the two mechanisms of RFC 6242 §4: end-of-message `]]>]]>` (NETCONF
//!    1.0, and for the `<hello>`) and chunks `\n#<size>\n…\n##\n` (NETCONF 1.1). [`FrameDecoder`] and [`encode_frame`]
//!    have **no I/O**: they are tested and fuzzed without network.
//! 2. **Open** an SSH session (`russh`) to the subsystem `netconf`, checking
//!    the host key **before** any authentication (RFC 6242 §6): [`TransportNetconf::connect_ssh`].
//! 3. **Send and receive** complete messages with
//!    timeouts: [`TransportNetconf`], generic over a `AsyncRead + AsyncWrite + Unpin + Send` stream, so
//!    usable with an in-memory stream (tests, simulator).
//!
//! No secret leaves this module in an error,
//! a `Debug`, a `Display` or a `tracing` trace: see [`Secret`].
//!
//! ```no_run
//! use nos_connect::netconf_transport::{
//!     Authentication, SshTarget, TransportTimeouts, Secret, TransportNetconf, HostVerification,
//! };
//! # async fn example() -> Result<(), nos_connect::errors::ConnectionError> {
//! let target = SshTarget::new_value(
//!     "198.51.100.7",
//!     "admin",
//!     Authentication::Password(Secret::from_env("NOS_MDP_EXEMPLE")?),
//!     HostVerification::Fingerprint("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()),
//! );
//! let mut transport = TransportNetconf::connect_ssh(&target, TransportTimeouts::default()).await?;
//! transport.send(b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>").await?;
//! let _hello = transport.receive().await?;
//! transport.close().await?;
//! # Ok(()) }
//! ```

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use russh::keys::{
    HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
    decode_secret_key,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::errors::ConnectionError;

/// IANA-assigned NETCONF over SSH port (RFC 6242 §3), default value of [`SshTarget`].
pub const NETCONF_DEFAULT_PORT: u16 = 830;

/// Default maximum size of a message: 256 MiB.
pub const DEFAULT_MESSAGE_LIMIT: usize = 256 * 1024 * 1024;

/// Sequence that ends a message in [`FrameMode::EndOfMessage`] mode (RFC 6242 §4.3).
pub const END_OF_MESSAGE: &[u8] = b"]]>]]>";

/// Message splitting mechanism (RFC 6242 §4).
///
/// ```
/// use nos_connect::netconf_transport::FrameMode;
/// assert_ne!(FrameMode::EndOfMessage, FrameMode::Chunks);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameMode {
    /// Each message is followed by `]]>]]>` (`base:1.0`). Also used for
    /// the two `<hello>` regardless of the negotiated version.
    EndOfMessage,
    /// Chunked messages: `\n#<size>\n<bytes>` repeated, then `\n##\n` (`base:1.1`). The size
    /// ranges from 1 to 4294967295 and counts **bytes**.
    Chunks,
}

/// Incremental stream splitter, without I/O.
///
/// # Rules
///
/// - `push` receives bytes (as many as wanted, cut anywhere, even in the middle of
///   a separator or chunk header) and returns the **complete messages** already
///   received, without the splitting; the rest is kept for the next call.
/// - [`FrameMode::Chunks`] mode: header `\n#` + 1 to 10 digits (no leading zero, value
///   from 1 to 4294967295) + `\n`. End of message `\n##\n` only after at
///   least one chunk. Any other byte in these places gives `InvalidFrame`: in
///   particular `]]>]]>` received instead of a header (a device still in
///   NETCONF 1.0), a chunk size `0`, a leading zero, more than 10
///   digits, a value above 4294967295, a missing initial LF. Never a
///   `panic!`. In the payload of a chunk, `]]>]]>` is data like any other.
/// - [`FrameMode::EndOfMessage`] mode: the message ends at the first `]]>]]>`, even if the
///   separator is cut between two calls. Whitespace (space, tab, `\r`,
///   `\n`) **between** two messages, before the start of the next, is
///   ignored. An empty message (nothing but whitespace before `]]>]]>`)
///   gives `InvalidFrame`, as does a chunked message without any byte.
/// - **Size limit** (`with_limit`): it applies to the **payload** of a message, without
///   separator or headers. A message of `limit` bytes is accepted, `limit + 1` bytes is
///   refused (`MessageTooBig { limit }`) in both modes. In chunked mode the announced size is enough to
///   refuse (sum of the chunks of the message): the decoder **never** reserves
///   memory based on an announced size (RFC 6242 §4.2: no overflow).
/// - After an error, the decoder is **unusable**: any following call returns
///   the same error category. The transport then closes the session.
///
/// # Mode change
///
/// After the two `<hello>`, if both peers announce `base:1.1`, we switch to [`FrameMode::Chunks`]
/// with [`FrameDecoder::change_mode`], **between two messages**. Bytes already received but
/// not yet consumed are re-read in the new mode. To make this switch
/// safe even when a single network packet contains the `<hello>` and the
/// next message, the transport uses [`FrameDecoder::feed`] then [`FrameDecoder::next`] (one message at a
/// time); `push` returns all complete messages of the current mode, to
/// be used only when the mode no longer changes.
///
/// ```no_run
/// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
/// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
/// let mut d = FrameDecoder::new(FrameMode::Chunks);
/// assert!(d.push(b"\n#4\n<rp")?.is_empty());
/// let messages = d.push(b"c/>\n##\n")?;
/// assert_eq!(messages, vec![b"<rpc/>".to_vec()]);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    mode: FrameMode,
    limit: usize,
    /// Bytes received, not yet parsed: `buffer[pos..]`.
    buffer: Vec<u8>,
    pos: usize,
    /// End-of-message mode: from this index of the buffer, the separator has not been searched for.
    scan: usize,
    /// End-of-message mode: no byte of the current message has yet been seen.
    message_start: bool,
    /// Chunked mode: payload of the chunks already received of the current message.
    current: Vec<u8>,
    state: ChunksState,
    /// `true` right after `next` returned a message, as long as no byte is added.
    boundary: bool,
    error: Option<ConnectionError>,
}

/// State of parsing in chunked mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunksState {
    /// Expected header; `first` is `true` as long as no chunk of the message has arrived.
    Header { first: bool },
    /// Chunk payload: bytes remaining to read.
    Load { remaining: u64 },
}

/// Maximum size of a chunk header (`\n#` + 10 digits + `\n`).
const HEADER_MAX: usize = 13;
/// Largest chunk size (RFC 6242 §4.2).
const CHUNK_MAX: u64 = 4_294_967_295;
/// Margin (separators, whitespace, headers) accepted beyond the limit by `feed`.
const BUFFER_MARGIN: usize = 64;
/// Size of the slices with which `push` feeds the decoder.
const PUSH_SLICE: usize = 64 * 1024;

/// Result of parsing a chunk header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    /// `\n#<size>\n`: size and byte count of the header.
    Chunk { size: u64, length: usize },
    /// `\n##\n`.
    End,
}

fn invalid_frame(reason: &str) -> ConnectionError {
    ConnectionError::InvalidFrame {
        reason: reason.to_owned(),
    }
}

/// Parses a chunk header at the start of `bytes`. `Ok(None)`: bytes are missing.
/// Each byte is validated as soon as it is there (an invalid byte is refused without waiting for the rest).
fn parse_header(bytes: &[u8]) -> Result<Option<Header>, ConnectionError> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    if first != b'\n' {
        return Err(invalid_frame("chunk header expected (initial LF missing)"));
    }
    let Some(&hash) = bytes.get(1) else {
        return Ok(None);
    };
    if hash != b'#' {
        return Err(invalid_frame("chunk header expected ('#' missing)"));
    }
    let Some(&start) = bytes.get(2) else {
        return Ok(None);
    };
    if start == b'#' {
        return match bytes.get(3) {
            None => Ok(None),
            Some(b'\n') => Ok(Some(Header::End)),
            Some(_) => Err(invalid_frame("malformed end of message after '##'")),
        };
    }
    if !(b'1'..=b'9').contains(&start) {
        return Err(invalid_frame(
            "invalid chunk size (digit 1 to 9 expected, no leading zero and no zero size)",
        ));
    }
    let mut size = u64::from(start - b'0');
    for (i, &byte) in bytes.iter().enumerate().skip(3) {
        match byte {
            b'\n' => {
                return Ok(Some(Header::Chunk {
                    size,
                    length: i + 1,
                }));
            }
            b'0'..=b'9' => {
                // A number without leading zero of 11 digits already exceeds 4294967295: the
                // value bound also imposes the 10-digit bound, and `size` never overflows.
                size = size * 10 + u64::from(byte - b'0');
                if size > CHUNK_MAX {
                    return Err(invalid_frame(
                        "chunk size above 4294967295 (or more than 10 digits)",
                    ));
                }
            }
            _ => {
                return Err(invalid_frame("invalid character in chunk size"));
            }
        }
    }
    Ok(None)
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// Position of the first `]]>]]>` in `bytes` starting from `since`.
fn find_separator(bytes: &[u8], since: usize) -> Option<usize> {
    bytes
        .get(since..)?
        .windows(END_OF_MESSAGE.len())
        .position(|window| window == END_OF_MESSAGE)
        .map(|i| i + since)
}

impl FrameDecoder {
    /// Decoder in the given mode, with the default limit ([`DEFAULT_MESSAGE_LIMIT`]).
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let _x = FrameDecoder::new(FrameMode::EndOfMessage);
    /// ```
    pub fn new(mode: FrameMode) -> FrameDecoder {
        FrameDecoder {
            mode,
            limit: DEFAULT_MESSAGE_LIMIT,
            buffer: Vec::new(),
            pos: 0,
            scan: 0,
            message_start: true,
            current: Vec::new(),
            state: ChunksState::Header { first: true },
            boundary: false,
            error: None,
        }
    }

    /// Sets the maximum size of a message, in bytes (`0` is refused
    /// in practice: any non-empty message exceeds the limit).
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let _x = FrameDecoder::new(FrameMode::Chunks).with_limit(1_048_576);
    /// ```
    pub fn with_limit(mut self, bytes: usize) -> FrameDecoder {
        self.limit = bytes;
        self
    }

    /// Current mode.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let d = FrameDecoder::new(FrameMode::EndOfMessage);
    /// assert_eq!(d.mode(), FrameMode::EndOfMessage);
    /// ```
    pub fn mode(&self) -> FrameMode {
        self.mode
    }

    /// Size limit of a message, in bytes.
    ///
    /// ```no_run
    /// # fn example(d: &nos_connect::netconf_transport::FrameDecoder) -> usize {
    /// d.limit()
    /// # }
    /// ```
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Adds bytes and returns all complete messages of the current mode (see the type).
    ///
    /// # Errors
    ///
    /// `InvalidFrame`, `MessageTooBig` (see the type). Complete messages decoded before the
    /// error in the same call are lost: the error closes the session.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let mut d = FrameDecoder::new(FrameMode::EndOfMessage);
    /// let m = d.push(b"<hello/>]]>]]><rpc")?;
    /// assert_eq!(m, vec![b"<hello/>".to_vec()]);
    /// # Ok(()) }
    /// ```
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, ConnectionError> {
        self.verify_state()?;
        let mut messages = Vec::new();
        for slice in bytes.chunks(PUSH_SLICE) {
            self.add(slice);
            while let Some(message) = self.next()? {
                messages.push(message);
            }
        }
        Ok(messages)
    }

    /// Adds bytes to the buffer **without decoding anything**: neither syntax nor message
    /// size (these checks are done in `next`). It only checks two things, immediately:
    ///
    /// - the decoder is not already in error (otherwise the same error category);
    /// - the buffer of **not yet parsed** bytes does not exceed `limit + 64` bytes
    ///   (margin for separators, whitespace and headers): `MessageTooBig`. This bounds
    ///   memory when the caller forgets to call `next`; `next` consumes bytes as it
    ///   goes (a complete chunk passes from the buffer to the current
    ///   message), so `feed` followed by `next` in a loop never exceeds this bound
    ///   as long as reads are of reasonable size. `push` itself splits a large
    ///   input into slices so that the rule is not applied wrongly.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let mut d = FrameDecoder::new(FrameMode::EndOfMessage);
    /// d.feed(b"<hello/>]]>]]>")?;
    /// assert!(d.next()?.is_some());
    /// # Ok(()) }
    /// ```
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
        self.verify_state()?;
        let waiting = self.buffer.len() - self.pos;
        if waiting.saturating_add(bytes.len()) > self.limit.saturating_add(BUFFER_MARGIN) {
            return Err(self.fail(ConnectionError::MessageTooBig { limit: self.limit }));
        }
        self.add(bytes);
        Ok(())
    }

    /// Returns the next complete message already fed, if any (`Ok(None)` otherwise).
    ///
    /// ```no_run
    /// # fn example(d: &mut nos_connect::netconf_transport::FrameDecoder)
    /// #     -> Result<(), nos_connect::errors::ConnectionError> {
    /// while let Some(message) = d.next()? {
    ///     println!("{} octets", message.len());
    /// }
    /// # Ok(()) }
    /// ```
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Vec<u8>>, ConnectionError> {
        self.verify_state()?;
        let outcome = match self.mode {
            FrameMode::EndOfMessage => self.next_end_of_message(),
            FrameMode::Chunks => self.next_chunks(),
        };
        match outcome {
            Ok(Some(message)) => {
                self.boundary = true;
                self.compact();
                Ok(Some(message))
            }
            Ok(None) => {
                self.boundary = false;
                self.compact();
                Ok(None)
            }
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Changes mode between two messages. Bytes pending are re-read in the new mode. Does
    /// nothing if the mode is already the requested one. Called in the middle of a message
    /// (bytes pending of an incomplete message), the decoder goes into the error state.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let mut d = FrameDecoder::new(FrameMode::EndOfMessage);
    /// d.change_mode(FrameMode::Chunks);
    /// assert_eq!(d.mode(), FrameMode::Chunks);
    /// ```
    pub fn change_mode(&mut self, mode: FrameMode) {
        if self.mode == mode || self.error.is_some() {
            return;
        }
        if self.middle_of_message() {
            self.fail(invalid_frame("mode change in the middle of a message"));
            return;
        }
        self.mode = mode;
        self.current.clear();
        self.state = ChunksState::Header { first: true };
        self.message_start = true;
        self.scan = self.pos;
    }

    /// Number of bytes received and not yet returned (incomplete message).
    ///
    /// ```no_run
    /// # fn example(d: &nos_connect::netconf_transport::FrameDecoder) -> usize {
    /// d.pending_bytes()
    /// # }
    /// ```
    pub fn pending_bytes(&self) -> usize {
        (self.buffer.len() - self.pos) + self.current.len()
    }

    /// To call when the stream ends: `InvalidFrame` ("stream ended in the middle
    /// of a message") if an incomplete message remains, `Ok(())` otherwise.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let d = FrameDecoder::new(FrameMode::Chunks);
    /// assert!(d.terminate().is_ok());
    /// ```
    pub fn terminate(self) -> Result<(), ConnectionError> {
        self.end_of_flow()
    }

    /// End-of-stream check, without consuming the decoder.
    fn end_of_flow(&self) -> Result<(), ConnectionError> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        if self.middle_of_message_strict() {
            Err(invalid_frame("stream ended in the middle of a message"))
        } else {
            Ok(())
        }
    }

    fn verify_state(&self) -> Result<(), ConnectionError> {
        match &self.error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    /// Goes into the (final) error state and returns the error.
    fn fail(&mut self, error: ConnectionError) -> ConnectionError {
        self.error = Some(error.clone());
        self.buffer = Vec::new();
        self.pos = 0;
        self.current = Vec::new();
        error
    }

    /// Adds bytes without size check (the caller bounds the slices).
    fn add(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
        self.boundary = false;
    }

    /// Frees already consumed bytes when they are numerous.
    fn compact(&mut self) {
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
            self.scan = 0;
        } else if self.pos >= 64 * 1024 && self.pos * 2 >= self.buffer.len() {
            self.buffer.drain(..self.pos);
            self.scan = self.scan.saturating_sub(self.pos);
            self.pos = 0;
        }
    }

    /// A message has started (non-whitespace bytes pending, or parsing begun).
    fn middle_of_message_strict(&self) -> bool {
        let waiting = &self.buffer[self.pos..];
        match self.mode {
            FrameMode::EndOfMessage => {
                !self.message_start || !waiting.iter().copied().all(is_blank)
            }
            FrameMode::Chunks => {
                self.state != (ChunksState::Header { first: true })
                    || !self.current.is_empty()
                    || !waiting.is_empty()
            }
        }
    }

    /// Like the strict version, but the bytes pending just after a message returned by
    /// `next` belong to the next message: they will be re-read in the new mode.
    fn middle_of_message(&self) -> bool {
        if self.boundary {
            match self.mode {
                FrameMode::EndOfMessage => !self.message_start,
                FrameMode::Chunks => {
                    self.state != (ChunksState::Header { first: true }) || !self.current.is_empty()
                }
            }
        } else {
            self.middle_of_message_strict()
        }
    }

    fn next_end_of_message(&mut self) -> Result<Option<Vec<u8>>, ConnectionError> {
        if self.message_start {
            while self.pos < self.buffer.len() && is_blank(self.buffer[self.pos]) {
                self.pos += 1;
            }
            if self.pos == self.buffer.len() {
                return Ok(None);
            }
            self.message_start = false;
        }
        let since = self.scan.max(self.pos);
        if let Some(end) = find_separator(&self.buffer, since) {
            let size = end - self.pos;
            if size > self.limit {
                return Err(ConnectionError::MessageTooBig { limit: self.limit });
            }
            if size == 0 {
                return Err(invalid_frame("empty message"));
            }
            let message = self.buffer[self.pos..end].to_vec();
            self.pos = end + END_OF_MESSAGE.len();
            self.scan = self.pos;
            self.message_start = true;
            return Ok(Some(message));
        }
        // The separator may start in the last bytes: they will be re-examined.
        let remains = END_OF_MESSAGE.len() - 1;
        self.scan = self.buffer.len().saturating_sub(remains).max(self.pos);
        if self.scan - self.pos > self.limit {
            return Err(ConnectionError::MessageTooBig { limit: self.limit });
        }
        Ok(None)
    }

    fn next_chunks(&mut self) -> Result<Option<Vec<u8>>, ConnectionError> {
        loop {
            match self.state {
                ChunksState::Header { first } => {
                    let end = self.buffer.len().min(self.pos + HEADER_MAX);
                    match parse_header(&self.buffer[self.pos..end])? {
                        None => return Ok(None),
                        Some(Header::End) => {
                            if first {
                                return Err(invalid_frame("end of message without any chunk"));
                            }
                            self.pos += 4;
                            self.state = ChunksState::Header { first: true };
                            return Ok(Some(std::mem::take(&mut self.current)));
                        }
                        Some(Header::Chunk { size, length }) => {
                            let total = (self.current.len() as u64).saturating_add(size);
                            if total > self.limit as u64 {
                                return Err(ConnectionError::MessageTooBig { limit: self.limit });
                            }
                            self.pos += length;
                            self.state = ChunksState::Load { remaining: size };
                        }
                    }
                }
                ChunksState::Load { remaining } => {
                    let available = (self.buffer.len() - self.pos) as u64;
                    let socket = remaining.min(available);
                    if socket == 0 {
                        return Ok(None);
                    }
                    // `socket` <= available bytes: fits in a usize.
                    let socket_bytes = socket as usize;
                    self.current
                        .extend_from_slice(&self.buffer[self.pos..self.pos + socket_bytes]);
                    self.pos += socket_bytes;
                    self.state = if remaining == socket {
                        ChunksState::Header { first: false }
                    } else {
                        ChunksState::Load {
                            remaining: remaining - socket,
                        }
                    };
                }
            }
        }
    }
}

/// Encodes a message for sending.
///
/// - [`FrameMode::EndOfMessage`]: the message followed by `]]>]]>`.
/// - [`FrameMode::Chunks`]: `\n#<size>\n<message>\n##\n`, as **a single chunk** (the
///   size is the number of UTF-8 bytes); a message of more than 4294967295 bytes is
///   split into several chunks of at most that size. Example: `<rpc/>` gives
///   `\n#6\n<rpc/>\n##\n`.
///
/// Precondition (checked by [`TransportNetconf::send`], not here): the message is non-empty,
/// and does not contain `]]>]]>` in end-of-message mode. An empty message is encoded as
/// `\n##\n` / `]]>]]>` alone, which the decoder rejects.
///
/// ```no_run
/// use nos_connect::netconf_transport::{encode_frame, FrameMode};
/// assert_eq!(encode_frame(b"<rpc/>", FrameMode::Chunks), b"\n#6\n<rpc/>\n##\n".to_vec());
/// assert_eq!(encode_frame(b"<rpc/>", FrameMode::EndOfMessage), b"<rpc/>]]>]]>".to_vec());
/// ```
pub fn encode_frame(message: &[u8], mode: FrameMode) -> Vec<u8> {
    match mode {
        FrameMode::EndOfMessage => {
            let mut output = Vec::with_capacity(message.len() + END_OF_MESSAGE.len());
            output.extend_from_slice(message);
            output.extend_from_slice(END_OF_MESSAGE);
            output
        }
        FrameMode::Chunks => {
            let maximum = usize::try_from(CHUNK_MAX).unwrap_or(usize::MAX);
            let mut output = Vec::with_capacity(message.len() + 32);
            for chunk in message.chunks(maximum) {
                output.extend_from_slice(format!("\n#{}\n", chunk.len()).as_bytes());
                output.extend_from_slice(chunk);
            }
            output.extend_from_slice(b"\n##\n");
            output
        }
    }
}

/// Secret (password, passphrase): `Debug` and `Display` display `***`.
///
/// The content can only be read via [`Secret::expose`], called only at the time of
/// SSH authentication. The memory is **not wiped** on destruction (no `zeroize`
/// in J1: open point). No `PartialEq` nor `Hash` (no secret comparison), no
/// `serde`. In J1, secrets come from environment variables
/// ([`Secret::from_env`], catalog §6.8).
///
/// ```
/// use nos_connect::netconf_transport::Secret;
/// let s = Secret::new("tres-secret".to_owned());
/// assert_eq!(format!("{s:?}"), "***");
/// assert_eq!(s.to_string(), "***");
/// ```
#[derive(Clone)]
pub struct Secret {
    value: String,
}

impl Secret {
    /// Wraps a value already in memory (tests, values read elsewhere).
    ///
    /// ```
    /// use nos_connect::netconf_transport::Secret;
    /// let _s = Secret::new("value".to_owned());
    /// ```
    pub fn new(value: String) -> Secret {
        Secret { value }
    }

    /// Reads the environment variable `variable_name`.
    ///
    /// # Errors
    ///
    /// `SecretAbsent { variable }` if it is missing, empty or not UTF-8; the error names the
    /// variable, never a value.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::Secret;
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _s = Secret::from_env("NOS_MDP_EXEMPLE")?;
    /// # Ok(()) }
    /// ```
    pub fn from_env(variable_name: &str) -> Result<Secret, ConnectionError> {
        match std::env::var(variable_name) {
            Ok(value) if !value.is_empty() => Ok(Secret { value }),
            _ => Err(ConnectionError::SecretAbsent {
                variable: variable_name.to_owned(),
            }),
        }
    }

    /// Plaintext value. Call only to authenticate; never display it, log it
    /// nor put it in an error.
    ///
    /// ```
    /// use nos_connect::netconf_transport::Secret;
    /// let s = Secret::new("v".to_owned());
    /// assert_eq!(s.expose(), "v");
    /// ```
    pub fn expose(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// Authentication method for the device. `Debug` shows no secret.
///
/// Supports password (`Password`), private key file (`Key`), in-memory private key PEM
/// (`KeyPem`, never written to disk), and hybrid private-key-then-password fallback
/// (`KeyOrPassword`).
///
/// ```
/// use nos_connect::netconf_transport::{Authentication, Secret};
/// let a = Authentication::Password(Secret::new("x".to_owned()));
/// assert!(!format!("{a:?}").contains('x'));
/// ```
#[derive(Debug, Clone)]
pub enum Authentication {
    /// Password (SSH `password`).
    Password(Secret),
    /// Private key read from a file (OpenSSH / PKCS#8).
    Key {
        /// Path to the private key (OpenSSH / PKCS#8 format).
        path: PathBuf,
        /// Passphrase of the key, if it is encrypted.
        phrase: Option<Secret>,
    },
    /// Private key held in memory (OpenSSH / PKCS#8 PEM text, e.g. decrypted from an authgroup).
    /// Never written to disk. `Debug` masks the secret (`***`).
    KeyPem {
        /// PEM-encoded private key text.
        private_key: Secret,
        /// Optional passphrase for an encrypted private key.
        phrase: Option<Secret>,
    },
    /// Combined authentication: tries the private key first, then falls back to the password
    /// if public-key authentication is rejected (fleet migration toward SSH key-only).
    KeyOrPassword {
        /// PEM-encoded private key text.
        private_key: Secret,
        /// Optional passphrase for an encrypted private key.
        phrase: Option<Secret>,
        /// Fallback password if public-key authentication is refused.
        password: Secret,
    },
}

/// SSH host key verification policy. **There is no option that accepts an
/// unknown key without verification** (RFC 6242 §6, `NSO-DEVICE-HOSTKEY-03`).
///
/// ```
/// use nos_connect::netconf_transport::HostVerification;
/// let _v = HostVerification::Fingerprint("SHA256:abc".to_owned());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostVerification {
    /// Expected SHA-256 fingerprint of the host key, in OpenSSH format:
    /// `SHA256:` followed by 43 base64 characters without `=`. An empty or malformed value is
    /// rejected **before** any network connection (`Ssh`).
    Fingerprint(String),
    /// File in OpenSSH `known_hosts` format. Rules:
    ///
    /// - the target is looked up under `[host]:port`; an entry `host` without brackets only applies
    ///   to port 22 and therefore does not match port 830;
    /// - several keys for the same host: **exactly one** must match;
    /// - an entry `@revoked` that matches the presented key: rejection (`HostKeyRefused`),
    ///   even if another entry accepts it;
    /// - **hashed** host entries (`|1|...`) and `@cert-authority`: explicit rejection in J1,
    ///   never silently ignored (`Ssh`, whose message says this kind of entry is not
    ///   supported);
    /// - host absent: `HostKeyRefused` with `fingerprint_expected: None`; host present with
    ///   other keys only: `HostKeyRefused` with the fingerprint of one of the expected keys.
    ///
    /// Unreadable file: `Io`.
    KnownFile(PathBuf),
}

/// Transport timeouts. Defaults: 10 s for connection, 60 s for a response (an
/// **idle** timeout: see `TransportNetconf::receive`).
///
/// ```
/// use std::time::Duration;
/// use nos_connect::netconf_transport::TransportTimeouts;
/// let d = TransportTimeouts::default();
/// assert_eq!(d.connection, Duration::from_secs(10));
/// assert_eq!(d.response, Duration::from_secs(60));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportTimeouts {
    /// Timeout to establish the TCP connection, the SSH session and open the subsystem. Beyond it:
    /// `TimeoutExceeded { operation: "connection" }`.
    pub connection: Duration,
    /// Idle timeout while waiting for a message from the device (`receive`): reset on
    /// each received byte. Beyond it: `TimeoutExceeded`.
    pub response: Duration,
}

impl Default for TransportTimeouts {
    fn default() -> TransportTimeouts {
        TransportTimeouts {
            connection: Duration::from_secs(10),
            response: Duration::from_secs(60),
        }
    }
}

/// Where and how to connect. `Debug` shows no secret.
///
/// ```
/// use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
/// let c = SshTarget::new_value(
///     "198.51.100.7",
///     "admin",
///     Authentication::Password(Secret::new("x".to_owned())),
///     HostVerification::Fingerprint("SHA256:abc".to_owned()),
/// );
/// assert_eq!(c.port, 830);
/// assert_eq!(c.address(), "198.51.100.7:830");
/// ```
#[derive(Debug, Clone)]
pub struct SshTarget {
    /// Name or address of the device.
    pub host: String,
    /// TCP port; 830 by default ([`NETCONF_DEFAULT_PORT`]).
    pub port: u16,
    /// SSH user name.
    pub user: String,
    /// Authentication.
    pub authentication: Authentication,
    /// Host key verification (mandatory).
    pub verification: HostVerification,
}

impl SshTarget {
    /// Target on port 830.
    ///
    /// ```
    /// # use nos_connect::netconf_transport::*;
    /// let c = SshTarget::new_value("h", "u", Authentication::Password(Secret::new(String::new())),
    ///     HostVerification::Fingerprint("SHA256:a".to_owned()));
    /// assert_eq!(c.port, NETCONF_DEFAULT_PORT);
    /// ```
    pub fn new_value(
        host: &str,
        user: &str,
        authentication: Authentication,
        verification: HostVerification,
    ) -> SshTarget {
        SshTarget {
            host: host.to_owned(),
            port: NETCONF_DEFAULT_PORT,
            user: user.to_owned(),
            authentication,
            verification,
        }
    }

    /// `host:port`, form used in errors (`[host]:port` if the host is an
    /// IPv6 address).
    ///
    /// ```no_run
    /// # fn example(c: &nos_connect::netconf_transport::SshTarget) -> String {
    /// c.address()
    /// # }
    /// ```
    pub fn address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Stream of an SSH session opened on the subsystem `netconf` (opaque type: the channel type of
/// `russh` is not part of the contract).
///
/// ```no_run
/// # fn exige_flux<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>() {}
/// # exige_flux::<nos_connect::netconf_transport::SshFlow>();
/// ```
pub struct SshFlow {
    channel: russh::ChannelStream<russh::client::Msg>,
    session: Option<russh::client::Handle<ClientManager>>,
    disconnection: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    eof_sent: bool,
}

impl fmt::Debug for SshFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluxSsh").finish_non_exhaustive()
    }
}

impl AsyncRead for SshFlow {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().channel).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshFlow {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().channel).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().channel).poll_flush(cx)
    }

    /// Sends end-of-stream on the channel then disconnects the SSH session. Errors from this
    /// close are ignored: the peer may have left before us.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.eof_sent {
            let _ignore = ready!(Pin::new(&mut this.channel).poll_shutdown(cx));
            this.eof_sent = true;
        }
        if let Some(session) = this.session.take() {
            this.disconnection = Some(Box::pin(async move {
                let _ignore = session
                    .disconnect(russh::Disconnect::ByApplication, "fermeture", "fr")
                    .await;
            }));
        }
        if let Some(disconnection) = this.disconnection.as_mut() {
            ready!(disconnection.as_mut().poll(cx));
            this.disconnection = None;
        }
        Poll::Ready(Ok(()))
    }
}

/// NETCONF transport: sends and receives **whole messages** (with no visible splitting).
///
/// # Behavior
///
/// - Initial mode [`FrameMode::EndOfMessage`] (the `<hello>`). [`TransportNetconf::pass_chunks`]
///   switches to [`FrameMode::Chunks`] in both directions; `ClientNetconf` calls it when
///   `base:1.1` is announced on both sides (RFC 6241 §8.1).
/// - `send` rejects an empty message, and in end-of-message mode a message that contains
///   `]]>]]>` (`InvalidFrame`).
/// - `receive` returns the next complete message; it fails (`TimeoutExceeded`) if nothing arrives
///   during `TransportTimeouts::response` (idle timeout). End of stream in the middle of a message: `InvalidFrame`; end of stream between
///   two messages: `ClosedSession`. After any error from `receive` or `send`, the
///   transport is unusable (`ClosedSession`).
/// - Network and SSH errors name the device (`host:port`, or the name given by
///   [`TransportNetconf::with_name`]); none contains a secret. `send` and `receive`
///   return the underlying error (without `Operation`): it is `ClientNetconf` that adds the device
///   and the operation.
///
/// ```no_run
/// use nos_connect::netconf_transport::{TransportTimeouts, TransportNetconf};
/// # async fn example() -> Result<(), nos_connect::errors::ConnectionError> {
/// let (client, _server) = tokio::io::duplex(65536);
/// let mut transport = TransportNetconf::on_flow(client, TransportTimeouts::default());
/// transport.send(b"<hello/>").await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct TransportNetconf<F> {
    flow: F,
    decoder: FrameDecoder,
    name: String,
    timeouts: TransportTimeouts,
    operation: String,
    unusable: bool,
    message_deadline: Duration,
}

/// Default total deadline to receive **one** message (one RPC reply): 15 minutes. It bounds the
/// whole reception, unlike [`TransportTimeouts::response`] which is an idle timeout reset by every
/// byte, so a device that trickles bytes forever cannot hold a session for ever.
pub const MESSAGE_DEADLINE_DEFAULT: Duration = Duration::from_secs(15 * 60);

impl<F> TransportNetconf<F>
where
    F: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Transport over an already open stream (in-memory stream, simulator, already open SSH channel).
    /// The device name in errors is `"flow"` until [`TransportNetconf::with_name`]
    /// is not called.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::on_flow(a, TransportTimeouts::default());
    /// ```
    pub fn on_flow(flow: F, timeouts: TransportTimeouts) -> TransportNetconf<F> {
        TransportNetconf {
            flow,
            decoder: FrameDecoder::new(FrameMode::EndOfMessage),
            name: "flux".to_owned(),
            timeouts,
            operation: "transport".to_owned(),
            unusable: false,
            message_deadline: MESSAGE_DEADLINE_DEFAULT,
        }
    }

    /// Gives the name (device or `host:port`) used in errors.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// # let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::on_flow(a, TransportTimeouts::default()).with_name("pe1");
    /// ```
    pub fn with_name(mut self, name: &str) -> TransportNetconf<F> {
        self.name = name.to_owned();
        self
    }

    /// Sets the maximum size of a received message (see [`FrameDecoder::with_limit`]).
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// # let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::on_flow(a, TransportTimeouts::default()).with_limit(1_048_576);
    /// ```
    pub fn with_limit(mut self, bytes: usize) -> TransportNetconf<F> {
        self.decoder.limit = bytes;
        self
    }

    /// Name used in errors.
    ///
    /// ```no_run
    /// # fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>) -> &str {
    /// t.name()
    /// # }
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Current chunking mode.
    ///
    /// ```no_run
    /// # fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> nos_connect::netconf_transport::FrameMode {
    /// t.mode()
    /// # }
    /// ```
    pub fn mode(&self) -> FrameMode {
        self.decoder.mode()
    }

    /// NETCONF operation name stored in `TimeoutExceeded.operation` (`hello`, `get-config`...).
    /// `ClientNetconf` sets it before each exchange; without it the value is `"transport"`.
    ///
    /// ```no_run
    /// # fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>) {
    /// t.current_operation("get-config");
    /// # }
    /// ```
    pub fn current_operation(&mut self, operation: &str) {
        self.operation = operation.to_owned();
    }

    /// Timeouts set.
    ///
    /// ```no_run
    /// # fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> nos_connect::netconf_transport::TransportTimeouts {
    /// t.timeouts()
    /// # }
    /// ```
    pub fn timeouts(&self) -> TransportTimeouts {
        self.timeouts
    }

    /// Sends a whole message (encoded according to the current mode, written in a single block then flushed).
    ///
    /// # Errors
    ///
    /// `InvalidFrame` (empty message or one containing `]]>]]>` in end-of-message mode), `Network`,
    /// `ClosedSession`, `TimeoutExceeded` (write blocked for `TransportTimeouts::response`, with
    /// the current operation).
    ///
    /// ```no_run
    /// # async fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<(), nos_connect::errors::ConnectionError> {
    /// t.send(b"<rpc message-id=\"1\"/>").await
    /// # }
    /// ```
    pub async fn send(&mut self, message: &[u8]) -> Result<(), ConnectionError> {
        if self.unusable {
            return Err(ConnectionError::ClosedSession);
        }
        let outcome = self.write_message(message).await;
        if outcome.is_err() {
            self.unusable = true;
        }
        outcome
    }

    /// Receives the next complete message (without splitting).
    ///
    /// The `TransportTimeouts::response` timeout is an **idle** timeout: it is reset on
    /// each read that returns bytes, and expires when nothing arrives during that duration.
    ///
    /// # Errors
    ///
    /// `TimeoutExceeded` (with the current operation, see [`TransportNetconf::current_operation`]), `InvalidFrame`, `MessageTooBig`, `Network`,
    /// `ClosedSession` (see the type).
    ///
    /// ```no_run
    /// # async fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<Vec<u8>, nos_connect::errors::ConnectionError> {
    /// t.receive().await
    /// # }
    /// ```
    pub async fn receive(&mut self) -> Result<Vec<u8>, ConnectionError> {
        if self.unusable {
            return Err(ConnectionError::ClosedSession);
        }
        let outcome = self.read_message().await;
        if outcome.is_err() {
            self.unusable = true;
        }
        outcome
    }

    /// Switches to chunked framing, in both directions, starting from the next message.
    ///
    /// ```no_run
    /// # fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>) {
    /// t.pass_chunks();
    /// # }
    /// ```
    pub fn pass_chunks(&mut self) {
        self.decoder.change_mode(FrameMode::Chunks);
    }

    /// Closes the channel (and the SSH session) cleanly. Does not try to read what the device
    /// might still send.
    ///
    /// ```no_run
    /// # async fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<(), nos_connect::errors::ConnectionError> {
    /// t.close().await
    /// # }
    /// ```
    pub async fn close(mut self) -> Result<(), ConnectionError> {
        let duration = self.timeouts.response;
        match tokio::time::timeout(duration, self.flow.shutdown()).await {
            Err(_) => Err(ConnectionError::TimeoutExceeded {
                operation: "fermeture".to_owned(),
                duration,
            }),
            Ok(Err(error)) if !closing_already_done(error.kind()) => {
                Err(ConnectionError::Network {
                    host: self.name,
                    message: error.to_string(),
                })
            }
            Ok(_) => Ok(()),
        }
    }

    async fn write_message(&mut self, message: &[u8]) -> Result<(), ConnectionError> {
        if message.is_empty() {
            return Err(invalid_frame("empty message"));
        }
        let mode = self.decoder.mode();
        if mode == FrameMode::EndOfMessage && contains_separator(message) {
            return Err(invalid_frame(
                "the message contains the end-of-message sequence",
            ));
        }
        let frame = encode_frame(message, mode);
        let duration = self.timeouts.response;
        let flow = &mut self.flow;
        let writing = async {
            flow.write_all(&frame).await?;
            flow.flush().await
        };
        match tokio::time::timeout(duration, writing).await {
            Err(_) => Err(ConnectionError::TimeoutExceeded {
                operation: self.operation.clone(),
                duration,
            }),
            Ok(Err(error)) => Err(ConnectionError::Network {
                host: self.name.clone(),
                message: error.to_string(),
            }),
            Ok(Ok(())) => {
                tracing::debug!(device = %self.name, bytes = frame.len(), "frame sent");
                Ok(())
            }
        }
    }

    /// Sets the **total** deadline to receive one message (one RPC reply), whatever the idle
    /// timeout ([`MESSAGE_DEADLINE_DEFAULT`] by default). Beyond it: `TimeoutExceeded`.
    ///
    /// ```no_run
    /// # fn example<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: nos_connect::netconf_transport::TransportNetconf<F>) {
    /// let _t = t.with_message_deadline(std::time::Duration::from_secs(300));
    /// # }
    /// ```
    #[must_use]
    pub fn with_message_deadline(mut self, deadline: Duration) -> Self {
        self.message_deadline = deadline;
        self
    }

    async fn read_message(&mut self) -> Result<Vec<u8>, ConnectionError> {
        let idle = self.timeouts.response;
        let total = self.message_deadline;
        let overall = std::time::Instant::now().checked_add(total);
        let mut reading = vec![0u8; READ_SIZE];
        loop {
            if let Some(message) = self.decoder.next()? {
                tracing::debug!(device = %self.name, bytes = message.len(), "message received");
                return Ok(message);
            }
            let remaining =
                overall.map(|end| end.saturating_duration_since(std::time::Instant::now()));
            if remaining.is_some_and(|r| r.is_zero()) {
                return Err(ConnectionError::TimeoutExceeded {
                    operation: self.operation.clone(),
                    duration: total,
                });
            }
            let duration = remaining.map_or(idle, |r| idle.min(r));
            match tokio::time::timeout(duration, self.flow.read(&mut reading)).await {
                Err(_) => {
                    let by_total = remaining.is_some_and(|r| r <= idle);
                    return Err(ConnectionError::TimeoutExceeded {
                        operation: self.operation.clone(),
                        duration: if by_total { total } else { idle },
                    });
                }
                Ok(Err(error)) => {
                    return Err(ConnectionError::Network {
                        host: self.name.clone(),
                        message: error.to_string(),
                    });
                }
                Ok(Ok(0)) => {
                    self.decoder.end_of_flow()?;
                    return Err(ConnectionError::ClosedSession);
                }
                Ok(Ok(consumed_all)) => self.decoder.add(&reading[..consumed_all]),
            }
        }
    }
}

/// Size of one read from the stream.
const READ_SIZE: usize = 16 * 1024;

fn contains_separator(message: &[u8]) -> bool {
    find_separator(message, 0).is_some()
}

/// Write errors that only say the peer has already gone.
fn closing_already_done(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind;
    matches!(
        kind,
        ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
    )
}

/// What the host key policy decided for the target.
#[derive(Debug)]
enum Policy {
    Fingerprint(String),
    Known(Vec<KnownEntry>),
}

/// Entry `known_hosts` that targets the target.
#[derive(Debug)]
struct KnownEntry {
    fingerprint: String,
    revoked_entry: bool,
}

impl Policy {
    fn verify(&self, host: &str, key: &PublicKey) -> Result<(), ConnectionError> {
        let received_entry = key.fingerprint(HashAlg::Sha256).to_string();
        let denial = |expected_value: Option<String>| ConnectionError::HostKeyRefused {
            host: host.to_owned(),
            fingerprint_received: received_entry.clone(),
            fingerprint_expected: expected_value,
        };
        match self {
            Policy::Fingerprint(expected_value) => {
                if *expected_value == received_entry {
                    Ok(())
                } else {
                    Err(denial(Some(expected_value.clone())))
                }
            }
            Policy::Known(entries) => {
                let first_expected = entries
                    .iter()
                    .find(|e| !e.revoked_entry)
                    .map(|e| e.fingerprint.clone());
                if entries
                    .iter()
                    .any(|e| e.revoked_entry && e.fingerprint == received_entry)
                {
                    return Err(denial(first_expected));
                }
                if entries
                    .iter()
                    .any(|e| !e.revoked_entry && e.fingerprint == received_entry)
                {
                    Ok(())
                } else {
                    Err(denial(first_expected))
                }
            }
        }
    }
}

/// An expected fingerprint is `SHA256:` followed by 43 base64 characters without `=`.
fn fingerprint_well_formed(fingerprint: &str) -> bool {
    match fingerprint.strip_prefix("SHA256:") {
        Some(remains) => {
            remains.len() == 43
                && remains
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        }
        None => false,
    }
}

/// Reads a `known_hosts` file and keeps the entries that target `pattern` (`[host]:port`).
/// Hashed entries and `@cert-authority` are rejected, never ignored.
fn read_known_hosts(
    text: &str,
    pattern: &str,
    address: &str,
) -> Result<Vec<KnownEntry>, ConnectionError> {
    let ssh = |message: String| ConnectionError::Ssh {
        host: address.to_owned(),
        message,
    };
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number_value = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(mut hosts) = fields.next() else {
            continue;
        };
        let mut revoked_entry = false;
        if hosts.starts_with('@') {
            match hosts {
                "@revoked" => revoked_entry = true,
                "@cert-authority" => {
                    return Err(ssh(format!(
                        "known_hosts line {number_value}: @cert-authority entries are not supported"
                    )));
                }
                other => {
                    return Err(ssh(format!(
                        "known_hosts line {number_value}: unknown marker {other}"
                    )));
                }
            }
            let Some(next) = fields.next() else {
                continue;
            };
            hosts = next;
        }
        if hosts.starts_with('|') {
            return Err(ssh(format!(
                "known_hosts line {number_value}: hashed host entries are not supported"
            )));
        }
        let (Some(type_cle), Some(base64)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !hosts.split(',').any(|m| m.eq_ignore_ascii_case(pattern)) {
            continue;
        }
        let key = PublicKey::from_openssh(&format!("{type_cle} {base64}")).map_err(|e| {
            ssh(format!(
                "known_hosts line {number_value}: unreadable key ({e})"
            ))
        })?;
        entries.push(KnownEntry {
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            revoked_entry,
        });
    }
    Ok(entries)
}

/// Checks the policy without network: fingerprint format, reading of the `known_hosts` file.
async fn prepare_policy(target: &SshTarget, address: &str) -> Result<Policy, ConnectionError> {
    match &target.verification {
        HostVerification::Fingerprint(expected_value) => {
            if fingerprint_well_formed(expected_value) {
                Ok(Policy::Fingerprint(expected_value.clone()))
            } else {
                Err(ConnectionError::Ssh {
                    host: address.to_owned(),
                    message: "expected fingerprint malformed (SHA256: and 43 base64 characters)"
                        .to_owned(),
                })
            }
        }
        HostVerification::KnownFile(path) => {
            let text = read_file(path).await?;
            let pattern = format!("[{}]:{}", target.host, target.port);
            read_known_hosts(&text, &pattern, address).map(Policy::Known)
        }
    }
}

async fn read_file(path: &Path) -> Result<String, ConnectionError> {
    tokio::fs::read_to_string(path)
        .await
        .map_err(|e| ConnectionError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })
}

/// Host key rejection recorded by the handler, reported by `connect_ssh`.
type SharedDenial = Arc<Mutex<Option<ConnectionError>>>;

/// Client-side `russh` handler: sole task, compare the host key to the policy.
struct ClientManager {
    policy: Policy,
    address: String,
    denial: SharedDenial,
}

impl russh::client::Handler for ClientManager {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let verdict = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => self.policy.verify(&self.address, key),
            PublicKeyOrCertificate::Certificate(_) => Err(ConnectionError::Ssh {
                host: self.address.clone(),
                message: "host certificates are not supported".to_owned(),
            }),
        };
        match verdict {
            Ok(()) => Ok(true),
            Err(error) => {
                if let Ok(mut denial) = self.denial.lock() {
                    *denial = Some(error);
                }
                Ok(false)
            }
        }
    }
}

fn note_denial(denial: &SharedDenial) -> Option<ConnectionError> {
    denial.lock().ok().and_then(|mut r| r.take())
}

/// Validates an in-memory SSH private key (OpenSSH or PKCS#8 PEM) with an optional passphrase
/// and returns `(algorithm_name, sha256_public_key_fingerprint)` without exposing any secret bytes.
///
/// ```no_run
/// use nos_connect::netconf_transport::{
///     generate_ephemeral_ed25519_keypair, inspect_ssh_private_key,
/// };
/// # fn example() -> Result<(), nos_connect::errors::ConnectionError> {
/// let (priv_pem, _pub_str, expected_fp) = generate_ephemeral_ed25519_keypair("test", None)?;
/// let (algo, fp) = inspect_ssh_private_key(&priv_pem, None)?;
/// assert_eq!(algo, "ssh-ed25519");
/// assert_eq!(fp, expected_fp);
/// # Ok(()) }
/// ```
pub fn inspect_ssh_private_key(
    private_key_pem: &str,
    passphrase: Option<&str>,
) -> Result<(String, String), ConnectionError> {
    let key = decode_secret_key(private_key_pem, passphrase).map_err(|_| ConnectionError::Ssh {
        host: "(local)".to_owned(),
        message: "cannot decode SSH private key (invalid format or wrong passphrase)".to_owned(),
    })?;
    let algo = key.algorithm().as_str().to_owned();
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    Ok((algo, fingerprint))
}

/// Generates an ephemeral Ed25519 SSH keypair in memory from `/dev/urandom` (optionally encrypted
/// with `passphrase`) and returns `(openssh_private_key, openssh_public_key, sha256_fingerprint)`.
///
/// Used by key rotation utilities and integration tests without ever writing key material to disk.
pub fn generate_ephemeral_ed25519_keypair(
    comment: &str,
    passphrase: Option<&str>,
) -> Result<(String, String, String), ConnectionError> {
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
    use russh::keys::ssh_key::rand_core::{TryCryptoRng, TryRng};
    use std::io::Read as _;

    struct DevUrandomRng;

    impl TryRng for DevUrandomRng {
        type Error = std::io::Error;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut buf = [0u8; 4];
            self.try_fill_bytes(&mut buf)?;
            Ok(u32::from_le_bytes(buf))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut buf = [0u8; 8];
            self.try_fill_bytes(&mut buf)?;
            Ok(u64::from_le_bytes(buf))
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            let mut f = std::fs::File::open("/dev/urandom")?;
            f.read_exact(dest)
        }
    }

    impl TryCryptoRng for DevUrandomRng {}

    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| ConnectionError::Io {
            path: PathBuf::from("/dev/urandom"),
            message: e.to_string(),
        })?;
    let pair = Ed25519Keypair::from_seed(&seed);
    seed.fill(0);
    let _ = std::hint::black_box(seed.as_mut_slice());

    let raw_key =
        PrivateKey::new(KeypairData::Ed25519(pair), comment).map_err(|_| ConnectionError::Ssh {
            host: "(local)".to_owned(),
            message: "failed to construct Ed25519 private key".to_owned(),
        })?;
    let pub_openssh = raw_key
        .public_key()
        .to_openssh()
        .map_err(|_| ConnectionError::Ssh {
            host: "(local)".to_owned(),
            message: "failed to format Ed25519 public key".to_owned(),
        })?;
    let fp = raw_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let final_key = match passphrase {
        Some(phrase) => raw_key
            .encrypt(&mut DevUrandomRng, phrase.as_bytes())
            .map_err(|_| ConnectionError::Ssh {
                host: "(local)".to_owned(),
                message: "failed to encrypt Ed25519 private key".to_owned(),
            })?,
        None => raw_key,
    };

    let priv_openssh = final_key
        .to_openssh(LineEnding::LF)
        .map_err(|_| ConnectionError::Ssh {
            host: "(local)".to_owned(),
            message: "failed to serialize Ed25519 private key".to_owned(),
        })?
        .to_string();

    Ok((priv_openssh, pub_openssh, fp))
}

/// Maximum size in bytes of an SSH private key file read from disk.
const PRIVATE_KEY_FILE_MAX_BYTES: u64 = 256 * 1024;

/// Decoded credentials prepared before opening the TCP connection.
enum PreparedAuthentication {
    Password(Secret),
    Key(Arc<PrivateKey>),
    KeyOrPassword {
        key: Arc<PrivateKey>,
        password: Secret,
    },
}

fn decode_private_key_in_memory(
    pem: &str,
    phrase: Option<&Secret>,
    address: &str,
) -> Result<Arc<PrivateKey>, ConnectionError> {
    let key =
        decode_secret_key(pem, phrase.map(Secret::expose)).map_err(|_| ConnectionError::Ssh {
            host: address.to_owned(),
            message: "cannot decode SSH private key (invalid format or wrong passphrase)"
                .to_owned(),
        })?;
    Ok(Arc::new(key))
}

async fn load_private_key_file(
    path: &Path,
    phrase: Option<&Secret>,
    address: &str,
) -> Result<Arc<PrivateKey>, ConnectionError> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| ConnectionError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
    if !meta.is_file() {
        return Err(ConnectionError::Ssh {
            host: address.to_owned(),
            message: "private key path is not a regular file".to_owned(),
        });
    }
    if meta.len() > PRIVATE_KEY_FILE_MAX_BYTES {
        return Err(ConnectionError::Ssh {
            host: address.to_owned(),
            message: format!(
                "private key file exceeds maximum size ({PRIVATE_KEY_FILE_MAX_BYTES} bytes)"
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(ConnectionError::Ssh {
                host: address.to_owned(),
                message: "private key file permissions are too open (group/other bits must be 0)"
                    .to_owned(),
            });
        }
    }
    let mut bytes = tokio::fs::read(path)
        .await
        .map_err(|e| ConnectionError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
    let decoded = match std::str::from_utf8(&bytes) {
        Ok(text) => decode_private_key_in_memory(text, phrase, address),
        Err(_) => Err(ConnectionError::Ssh {
            host: address.to_owned(),
            message: "private key file is not valid UTF-8".to_owned(),
        }),
    };
    bytes.fill(0);
    let _ = std::hint::black_box(bytes.as_mut_slice());
    decoded
}

async fn prepare_authentication(
    authentication: &Authentication,
    address: &str,
) -> Result<PreparedAuthentication, ConnectionError> {
    match authentication {
        Authentication::Password(password) => {
            Ok(PreparedAuthentication::Password(password.clone()))
        }
        Authentication::Key { path, phrase } => {
            let key = load_private_key_file(path, phrase.as_ref(), address).await?;
            Ok(PreparedAuthentication::Key(key))
        }
        Authentication::KeyPem {
            private_key,
            phrase,
        } => {
            let key = decode_private_key_in_memory(private_key.expose(), phrase.as_ref(), address)?;
            Ok(PreparedAuthentication::Key(key))
        }
        Authentication::KeyOrPassword {
            private_key,
            phrase,
            password,
        } => {
            let key = decode_private_key_in_memory(private_key.expose(), phrase.as_ref(), address)?;
            Ok(PreparedAuthentication::KeyOrPassword {
                key,
                password: password.clone(),
            })
        }
    }
}

async fn authenticate_publickey_with_rsa_negotiation(
    session: &mut russh::client::Handle<ClientManager>,
    user: &str,
    key: Arc<PrivateKey>,
    address: &str,
) -> Result<bool, ConnectionError> {
    let ssh = |e: russh::Error| ConnectionError::Ssh {
        host: address.to_owned(),
        message: e.to_string(),
    };
    let hash_alg = if key.algorithm().is_rsa() {
        session
            .best_supported_rsa_hash()
            .await
            .map_err(ssh)?
            .flatten()
            .or(Some(HashAlg::Sha256))
    } else {
        None
    };
    let result = session
        .authenticate_publickey(user.to_owned(), PrivateKeyWithHashAlg::new(key, hash_alg))
        .await
        .map_err(ssh)?;
    Ok(result.success())
}

/// Steps 2 to 5 of `connect_ssh` (TCP, keys, authentication, subsystem).
async fn establish(
    target: &SshTarget,
    prepared_auth: PreparedAuthentication,
    policy: Policy,
    address: &str,
) -> Result<SshFlow, ConnectionError> {
    let ssh = |e: russh::Error| ConnectionError::Ssh {
        host: address.to_owned(),
        message: e.to_string(),
    };
    let socket = tokio::net::TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|e| ConnectionError::Network {
            host: address.to_owned(),
            message: e.to_string(),
        })?;
    if let Err(error) = socket.set_nodelay(true) {
        tracing::debug!(device = %address, %error, "TCP_NODELAY not applied");
    }
    let denial: SharedDenial = Arc::new(Mutex::new(None));
    let manager = ClientManager {
        policy,
        address: address.to_owned(),
        denial: denial.clone(),
    };
    let config = Arc::new(russh::client::Config::default());
    let mut session = match russh::client::connect_stream(config, socket, manager).await {
        Ok(session) => session,
        Err(error) => return Err(note_denial(&denial).unwrap_or_else(|| ssh(error))),
    };
    if let Some(error) = note_denial(&denial) {
        return Err(error);
    }
    tracing::debug!(device = %address, "host key verified");
    let auth_succeeded = match prepared_auth {
        PreparedAuthentication::Password(password) => session
            .authenticate_password(target.user.clone(), password.expose().to_owned())
            .await
            .map_err(ssh)?
            .success(),
        PreparedAuthentication::Key(key) => {
            authenticate_publickey_with_rsa_negotiation(&mut session, &target.user, key, address)
                .await?
        }
        PreparedAuthentication::KeyOrPassword { key, password } => {
            if authenticate_publickey_with_rsa_negotiation(&mut session, &target.user, key, address)
                .await?
            {
                true
            } else {
                session
                    .authenticate_password(target.user.clone(), password.expose().to_owned())
                    .await
                    .map_err(ssh)?
                    .success()
            }
        }
    };
    if !auth_succeeded {
        return Err(ConnectionError::AuthenticationDenied {
            host: address.to_owned(),
            user: target.user.clone(),
        });
    }
    let mut channel = session.channel_open_session().await.map_err(ssh)?;
    channel
        .request_subsystem(true, "netconf")
        .await
        .map_err(ssh)?;
    loop {
        match channel.wait().await {
            Some(russh::ChannelMsg::Success) => break,
            Some(russh::ChannelMsg::Failure) => {
                return Err(ConnectionError::Ssh {
                    host: address.to_owned(),
                    message: "the netconf subsystem was refused".to_owned(),
                });
            }
            Some(_) => {}
            None => {
                return Err(ConnectionError::Ssh {
                    host: address.to_owned(),
                    message: "channel closed before the netconf subsystem was opened".to_owned(),
                });
            }
        }
    }
    tracing::debug!(device = %address, "netconf subsystem opened");
    Ok(SshFlow {
        channel: channel.into_stream(),
        session: Some(session),
        disconnection: None,
        eof_sent: false,
    })
}

async fn open_ssh(
    target: &SshTarget,
    timeouts: TransportTimeouts,
    address: &str,
) -> Result<TransportNetconf<SshFlow>, ConnectionError> {
    let policy = prepare_policy(target, address).await?;
    let prepared_auth = prepare_authentication(&target.authentication, address).await?;
    let steps = establish(target, prepared_auth, policy, address);
    match tokio::time::timeout(timeouts.connection, steps).await {
        Ok(flow) => Ok(TransportNetconf::on_flow(flow?, timeouts).with_name(address)),
        Err(_) => Err(ConnectionError::TimeoutExceeded {
            operation: "connexion".to_owned(),
            duration: timeouts.connection,
        }),
    }
}

impl TransportNetconf<SshFlow> {
    /// Opens an SSH session and the subsystem `netconf`.
    ///
    /// # Required order
    ///
    /// 1. Validate the target without network: expected fingerprint well formed (`Ssh`).
    /// 2. TCP connection (at most `TransportTimeouts::connection` for all of steps 2 to 5;
    ///    `TimeoutExceeded { operation: "connection" }`): `Network` with `host:port`.
    /// 3. SSH key exchange. The host key is compared to `verification` **before any
    ///    authentication**: on mismatch, the connection is cut and the error is
    ///    `HostKeyRefused`; no password has been sent (RFC 6242 §6).
    /// 4. Authentication: `AuthenticationDenied { host, user }`.
    /// 5. Opening a session channel and requesting the **subsystem `netconf`** (never a
    ///    shell, RFC 6242 §3); refusal: `Ssh`.
    ///
    /// All errors of this function are wrapped in `ConnectionError::Operation`
    /// (device `host:port`, operation `connection`); `cause()` yields `Network`, `Ssh`,
    /// `HostKeyRefused`, `AuthenticationDenied`, `TimeoutExceeded`, `Io`...
    ///
    /// The returned transport is in [`FrameMode::EndOfMessage`] mode. No `<hello>` is
    /// exchanged here (it is `ClientNetconf::open`). The transport's name is `host:port`.
    ///
    /// No secret appears in errors nor in the `tracing` traces.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::*;
    /// # async fn example() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let target = SshTarget::new_value(
    ///     "198.51.100.7",
    ///     "admin",
    ///     Authentication::Password(Secret::from_env("NOS_MDP_EXEMPLE")?),
    ///     HostVerification::KnownFile("/etc/nos/hotes_connus".into()),
    /// );
    /// let _t = TransportNetconf::connect_ssh(&target, TransportTimeouts::default()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn connect_ssh(
        target: &SshTarget,
        timeouts: TransportTimeouts,
    ) -> Result<TransportNetconf<SshFlow>, ConnectionError> {
        let address = target.address();
        open_ssh(target, timeouts, &address)
            .await
            .map_err(|source| ConnectionError::Operation {
                device: address.clone(),
                operation: "connexion".to_owned(),
                source: Box::new(source),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> Option<PublicKey> {
        use russh::keys::PrivateKey;
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[7u8; 32])),
            "",
        )
        .ok()
        .map(|k| k.public_key().clone())
    }

    fn short_timeouts() -> TransportTimeouts {
        TransportTimeouts {
            connection: Duration::from_secs(2),
            response: Duration::from_millis(400),
        }
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn header_all_lengths_from_1_to_10_digits() {
        for digits in 1..=10usize {
            let count = "1".repeat(digits);
            let header = format!("\n#{count}\n");
            let expected = Header::Chunk {
                size: count.parse::<u64>().unwrap_or(0),
                length: digits + 3,
            };
            assert_eq!(parse_header(header.as_bytes()), Ok(Some(expected)));
            // With a leading zero: always rejected.
            let with_zero = format!("\n#0{count}\n");
            assert!(
                matches!(
                    parse_header(with_zero.as_bytes()),
                    Err(ConnectionError::InvalidFrame { .. })
                ),
                "leading zero accepted for {digits} digits"
            );
        }
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn header_bounds_and_prefixes() {
        assert_eq!(
            parse_header(b"\n#4294967295\n"),
            Ok(Some(Header::Chunk {
                size: 4_294_967_295,
                length: 13
            }))
        );
        assert!(parse_header(b"\n#4294967296\n").is_err());
        assert!(parse_header(b"\n#99999999999\n").is_err());
        assert!(parse_header(b"\n#0\n").is_err());
        assert_eq!(parse_header(b"\n##\n"), Ok(Some(Header::End)));
        assert!(parse_header(b"\n##x").is_err());
        // Any prefix of a valid header requests the rest without error.
        let valid = b"\n#1234\n";
        for cut in 0..valid.len() {
            assert_eq!(parse_header(&valid[..cut]), Ok(None), "cut {cut}");
        }
        assert!(parse_header(b"x").is_err());
        assert!(parse_header(b"\nx").is_err());
    }

    // exigence: RFC6242-4.3-MUST-1
    #[test]
    fn separator_overlapping_each_cut() {
        for flow in [&b"x]]>]]>"[..], &b"]]>]x]]>]]>"[..], &b"a]]>]]]>]]>"[..]] {
            let expected: Vec<u8> = flow[..flow.len() - 6].to_vec();
            for outage in 0..=flow.len() {
                let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
                let mut messages = Vec::new();
                for slice in [&flow[..outage], &flow[outage..]] {
                    messages.extend(decoder.push(slice).unwrap_or_default());
                }
                assert_eq!(messages, vec![expected.clone()], "outage {outage}");
            }
        }
        assert_eq!(find_separator(b"ab]]>]]>", 0), Some(2));
        assert_eq!(find_separator(b"ab]]>]]>", 3), None);
        assert_eq!(find_separator(b"ab", 9), None);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn secret_masked_in_debug_and_display() {
        let secret = Secret::new("motdepasse-visible".to_owned());
        assert_eq!(format!("{secret:?}"), "***");
        assert_eq!(format!("{secret}"), "***");
        assert_eq!(secret.expose(), "motdepasse-visible");
        let auth = Authentication::Password(secret);
        assert!(!format!("{auth:?}").contains("motdepasse-visible"));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn encoder_empty_and_simple_messages() {
        assert_eq!(encode_frame(b"", FrameMode::Chunks), b"\n##\n".to_vec());
        assert_eq!(
            encode_frame(b"", FrameMode::EndOfMessage),
            b"]]>]]>".to_vec()
        );
        assert_eq!(
            encode_frame(b"abc", FrameMode::Chunks),
            b"\n#3\nabc\n##\n".to_vec()
        );
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn default_limit_and_feed_after_consumption() {
        assert_eq!(DEFAULT_MESSAGE_LIMIT, 268_435_456);
        assert_eq!(FrameDecoder::new(FrameMode::Chunks).limit(), 268_435_456);
        // Bytes already consumed do not count toward the limit bound + 64.
        let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage).with_limit(10);
        assert!(decoder.feed(b"<a/>]]>]]>xxxx").is_ok());
        assert_eq!(decoder.next(), Ok(Some(b"<a/>".to_vec())));
        assert!(decoder.feed(&[b'a'; 70]).is_ok());
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn feed_bounds_buffer() {
        let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage).with_limit(10);
        assert!(decoder.feed(&[b'a'; 74]).is_ok());
        let mut other = FrameDecoder::new(FrameMode::EndOfMessage).with_limit(10);
        let denial = other.feed(&[b'a'; 75]);
        assert!(matches!(
            denial,
            Err(ConnectionError::MessageTooBig { limit: 10 })
        ));
        // The decoder stays in error.
        assert!(matches!(
            other.next(),
            Err(ConnectionError::MessageTooBig { limit: 10 })
        ));
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn terminate_and_pending_bytes() {
        let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
        assert_eq!(decoder.pending_bytes(), 0);
        assert!(decoder.push(b"<a/>]]>]]>\r\n").is_ok());
        assert!(decoder.clone().terminate().is_ok());
        assert!(decoder.push(b"<b").is_ok());
        assert_eq!(decoder.pending_bytes(), 2);
        assert!(matches!(
            decoder.terminate(),
            Err(ConnectionError::InvalidFrame { .. })
        ));

        let mut chunks = FrameDecoder::new(FrameMode::Chunks);
        assert!(chunks.push(b"\n#2\nab\n").is_ok());
        assert!(matches!(
            chunks.terminate(),
            Err(ConnectionError::InvalidFrame { .. })
        ));
        let mut complete = FrameDecoder::new(FrameMode::Chunks);
        assert_eq!(complete.push(b"\n#2\nab\n##\n"), Ok(vec![b"ab".to_vec()]));
        assert!(complete.terminate().is_ok());
    }

    // exigence: RFC6241-8.1-MUST-5
    #[test]
    fn change_mode_no_effect_return_at_message_end() {
        let mut decoder = FrameDecoder::new(FrameMode::Chunks);
        decoder.change_mode(FrameMode::Chunks);
        assert_eq!(decoder.mode(), FrameMode::Chunks);
        assert_eq!(decoder.push(b"\n#1\na\n##\n"), Ok(vec![b"a".to_vec()]));
        decoder.change_mode(FrameMode::EndOfMessage);
        assert_eq!(decoder.mode(), FrameMode::EndOfMessage);
        assert_eq!(decoder.push(b"<b/>]]>]]>"), Ok(vec![b"<b/>".to_vec()]));
        // In the middle of a chunk: rejected.
        let mut middle = FrameDecoder::new(FrameMode::Chunks);
        assert!(middle.push(b"\n#5\nab").is_ok());
        middle.change_mode(FrameMode::EndOfMessage);
        assert!(matches!(
            middle.next(),
            Err(ConnectionError::InvalidFrame { .. })
        ));
    }

    // exigence: RFC6242-6-MUST-1
    #[test]
    fn fingerprint_expected_form() {
        assert!(fingerprint_well_formed(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(fingerprint_well_formed(
            "SHA256:aB+/0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!fingerprint_well_formed(""));
        assert!(!fingerprint_well_formed("SHA256:abc"));
        assert!(!fingerprint_well_formed(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
        assert!(!fingerprint_well_formed(
            "MD5:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!fingerprint_well_formed(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-"
        ));
    }

    // exigence: NSO-DEVICE-HOSTKEY-03
    #[test]
    fn known_hosts_rules() {
        let Some(key) = test_key() else {
            panic!("test key not built");
        };
        let openssh = key.to_openssh().unwrap_or_default();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let pattern = "[198.51.100.7]:830";

        // Entry with port: kept; entry without brackets (port 22): ignored.
        let text = format!(
            "# comment\n\n[198.51.100.7]:830,other {openssh}\n198.51.100.7 {openssh}\n[198.51.100.8]:830 {openssh}\n"
        );
        let entries = read_known_hosts(&text, pattern, "h").unwrap_or_default();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].fingerprint, fingerprint);
        assert!(!entries[0].revoked_entry);

        // @revoked: kept, marked.
        let revoked = read_known_hosts(&format!("@revoked {pattern} {openssh}\n"), pattern, "h");
        assert!(matches!(revoked, Ok(ref e) if e.len() == 1 && e[0].revoked_entry));

        // Hashed and @cert-authority: explicit rejection.
        let hashed = read_known_hosts(&format!("|1|aaaa|bbbb {openssh}\n"), pattern, "h");
        assert!(
            matches!(hashed, Err(ConnectionError::Ssh { ref message, .. })
            if message.contains("hashed"))
        );
        let authority = read_known_hosts(
            &format!("@cert-authority {pattern} {openssh}\n"),
            pattern,
            "h",
        );
        assert!(
            matches!(authority, Err(ConnectionError::Ssh { ref message, .. })
            if message.contains("cert-authority"))
        );
        let unknown = read_known_hosts(&format!("@other {pattern} {openssh}\n"), pattern, "h");
        assert!(matches!(unknown, Err(ConnectionError::Ssh { .. })));

        // Unreadable key on an entry that targets the target: error; elsewhere: ignored.
        let unreadable = read_known_hosts(&format!("{pattern} ssh-ed25519 !!!\n"), pattern, "h");
        assert!(matches!(unreadable, Err(ConnectionError::Ssh { .. })));
        let elsewhere = read_known_hosts("[other]:830 ssh-ed25519 !!!\n", pattern, "h");
        assert!(matches!(elsewhere, Ok(ref e) if e.is_empty()));
        // Host name case ignored.
        let letter_case = read_known_hosts(
            &format!("[HOST.EXAMPLE]:830 {openssh}\n"),
            "[host.example]:830",
            "h",
        );
        assert!(matches!(letter_case, Ok(ref e) if e.len() == 1));
    }

    // exigence: RFC6242-6-MUST-1
    #[test]
    fn policy_compares_fingerprints() {
        let Some(key) = test_key() else {
            panic!("test key not built");
        };
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let other = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();

        assert!(
            Policy::Fingerprint(fingerprint.clone())
                .verify("h", &key)
                .is_ok()
        );
        let denial = Policy::Fingerprint(other.clone()).verify("h:830", &key);
        assert!(
            matches!(denial, Err(ConnectionError::HostKeyRefused { ref host, ref fingerprint_received, ref fingerprint_expected })
            if host == "h:830" && *fingerprint_received == fingerprint && fingerprint_expected.as_deref() == Some(other.as_str()))
        );

        let entry = |e: &str, revoked_entry| KnownEntry {
            fingerprint: e.to_owned(),
            revoked_entry,
        };
        // Among several keys, exactly one must match.
        let several = Policy::Known(vec![entry(&other, false), entry(&fingerprint, false)]);
        assert!(several.verify("h", &key).is_ok());
        // Revoked: rejected even if another entry accepts it.
        let revoked_entry =
            Policy::Known(vec![entry(&fingerprint, false), entry(&fingerprint, true)]);
        assert!(matches!(
            revoked_entry.verify("h", &key),
            Err(ConnectionError::HostKeyRefused { .. })
        ));
        // Host absent: no expected fingerprint.
        let absent = Policy::Known(Vec::new());
        assert!(matches!(
            absent.verify("h", &key),
            Err(ConnectionError::HostKeyRefused {
                fingerprint_expected: None,
                ..
            })
        ));
        // Other keys only: the fingerprint of one of the expected keys.
        let others = Policy::Known(vec![entry(&other, false)]);
        assert!(matches!(
            others.verify("h", &key),
            Err(ConnectionError::HostKeyRefused { fingerprint_expected: Some(ref a), .. }) if *a == other
        ));
    }

    // exigence: RFC6242-6-MUST-1
    #[tokio::test]
    async fn invalid_target_rejected_before_network() {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            "u",
            Authentication::Password(Secret::new("x".to_owned())),
            HostVerification::Fingerprint("vide".to_owned()),
        );
        // Closed port: if the network were attempted, the error would be `Network`.
        target.port = 1;
        let malformed = TransportNetconf::connect_ssh(&target, short_timeouts()).await;
        assert!(matches!(
            malformed.err().as_ref().map(ConnectionError::cause),
            Some(ConnectionError::Ssh { message, .. }) if message.contains("malformed")
        ));
        target.verification = HostVerification::KnownFile("/nos-inexistant/known_hosts".into());
        let unreadable = TransportNetconf::connect_ssh(&target, short_timeouts()).await;
        assert!(matches!(
            unreadable.err().as_ref().map(ConnectionError::cause),
            Some(ConnectionError::Io { .. })
        ));
        target.verification = HostVerification::Fingerprint(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        );
        target.authentication = Authentication::Key {
            path: "/nos-inexistant/cle".into(),
            phrase: None,
        };
        let by_key = TransportNetconf::connect_ssh(&target, short_timeouts()).await;
        let error = by_key.err();
        assert!(matches!(
            error.as_ref().map(ConnectionError::cause),
            Some(ConnectionError::Io { .. })
        ));
        assert!(matches!(
            error,
            Some(ConnectionError::Operation { ref operation, .. }) if operation == "connexion"
        ));
    }

    // exigence: RFC6242-4.3-MUST-1
    #[tokio::test]
    async fn send_rejects_empty_message_and_separator() {
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        assert!(matches!(
            transport.send(b"").await,
            Err(ConnectionError::InvalidFrame { .. })
        ));
        assert!(matches!(
            transport.send(b"<a/>").await,
            Err(ConnectionError::ClosedSession)
        ));
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        assert!(matches!(
            transport.send(b"<a>]]>]]></a>").await,
            Err(ConnectionError::InvalidFrame { .. })
        ));
        // In chunked mode, the separator is just data like any other.
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        transport.pass_chunks();
        assert!(transport.send(b"<a>]]>]]></a>").await.is_ok());
    }

    // exigence: RFC6242-4.2-MUST-1
    #[tokio::test]
    async fn receive_end_of_flow() {
        // Between two messages: session closed.
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        assert!(pair.write_all(b"<a/>]]>]]>").await.is_ok());
        drop(pair);
        assert_eq!(transport.receive().await, Ok(b"<a/>".to_vec()));
        assert_eq!(
            transport.receive().await,
            Err(ConnectionError::ClosedSession)
        );
        // In the middle of a message: invalid frame.
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        assert!(pair.write_all(b"<a/").await.is_ok());
        drop(pair);
        assert!(matches!(
            transport.receive().await,
            Err(ConnectionError::InvalidFrame { .. })
        ));
    }

    // exigence: RFC6241-8.1-MUST-1
    #[tokio::test]
    async fn inactivity_timeout_relaunched_each_byte() {
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        let writer = tokio::spawn(async move {
            // In total longer than the timeout (400 ms), but never 400 ms without a byte.
            for chunk in [&b"<a"[..], b"/>", b"]]>", b"]]>"] {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = pair.write_all(chunk).await;
            }
            pair
        });
        assert_eq!(transport.receive().await, Ok(b"<a/>".to_vec()));
        let _pair = writer.await;
        // Nothing more arrives: the timeout expires with the current operation.
        transport.current_operation("get-config");
        assert!(matches!(
            transport.receive().await,
            Err(ConnectionError::TimeoutExceeded { ref operation, duration })
                if operation == "get-config" && duration == Duration::from_millis(400)
        ));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn network_error_named_device() {
        let (client, pair) = tokio::io::duplex(1024);
        drop(pair);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts()).with_name("pe1");
        assert_eq!(transport.name(), "pe1");
        assert_eq!(transport.timeouts(), short_timeouts());
        let send = transport.send(b"<a/>").await;
        assert!(matches!(send, Err(ConnectionError::Network { ref host, .. }) if host == "pe1"));
        assert!(transport.close().await.is_ok());
    }
}
