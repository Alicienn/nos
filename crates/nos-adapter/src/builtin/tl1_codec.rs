//! TL1 message codec (commands, responses `COMPLD`/`DENY`/`IP`/`PRTL`, autonomous messages,
//! incremental bounded stream decoder).

use thiserror::Error;

/// Default maximum TL1 message size in bytes (4 MiB).
pub const MAX_TL1_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Errors returned by TL1 encoding and decoding.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Tl1CodecError {
    /// Input value contains unescaped control characters or forbidden delimiters.
    #[error("invalid TL1 input value: {reason}")]
    InvalidValue {
        /// Explanation.
        reason: String,
    },
    /// Message exceeded `MAX_TL1_MESSAGE_BYTES`; decoder resynchronized to next terminator.
    #[error("TL1 message exceeded maximum size ({maximum} bytes)")]
    MessageTooLarge {
        /// Configured limit.
        maximum: usize,
    },
    /// Malformed TL1 frame or response header.
    #[error("malformed TL1 message: {reason}")]
    Malformed {
        /// Explanation.
        reason: String,
    },
    /// Response carried an unknown CTAG.
    #[error("unknown TL1 CTAG: {ctag}")]
    UnknownCtag {
        /// Received CTAG.
        ctag: String,
    },
}

/// TL1 autonomous message severity prefix (`*C`, `**`, `*^`, `A`).
///
/// ```
/// use nos_adapter::builtin::tl1_codec::Tl1Severity;
///
/// assert_ne!(Tl1Severity::Critical, Tl1Severity::Minor);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tl1Severity {
    /// `*C` (critical alarm).
    Critical,
    /// `**` (major alarm).
    Major,
    /// `*^` (minor alarm).
    Minor,
    /// `A` (autonomous informational/event message).
    Autonomous,
}

/// TL1 response completion code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tl1CompletionCode {
    /// `COMPLD`.
    Completed,
    /// `DENY`.
    Denied,
    /// `IP` (in progress).
    InProgress,
    /// `PRTL` (partial).
    Partial,
}

/// Parsed TL1 message from the stream decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tl1Message {
    /// Command response (`M  ctag COMPLD|DENY|IP|PRTL ... ;`).
    Response {
        /// Target identifier.
        tid: String,
        /// Correlation tag.
        ctag: String,
        /// Completion code.
        code: Tl1CompletionCode,
        /// Four-character error code when `DENY`.
        error_code: Option<String>,
        /// Quoted or unquoted data block lines.
        lines: Vec<String>,
        /// Terminator (`;` final, `>` partial continuation).
        terminator: char,
    },
    /// Autonomous event or alarm (`A  atag REPT ... ;`).
    Autonomous {
        /// Target identifier.
        tid: String,
        /// Autonomous tag.
        atag: String,
        /// Severity prefix.
        severity: Tl1Severity,
        /// Output code (e.g., `REPT ALM`).
        output_code: String,
        /// Data block lines.
        lines: Vec<String>,
    },
}

/// Encodes a TL1 input command `VERB:TID:AID:CTAG::[PARAMS];`.
pub fn encode_command(
    _verb: &str,
    _tid: &str,
    _aid: &str,
    _ctag: &str,
    _params: &[String],
) -> Result<String, Tl1CodecError> {
    Err(Tl1CodecError::InvalidValue {
        reason: "WP1127: encode_command stub".to_owned(),
    })
}

/// Incremental bounded TL1 stream decoder.
#[derive(Debug, Default)]
pub struct Tl1Decoder {
    max_message_bytes: usize,
}

impl Tl1Decoder {
    /// Creates a new [`Tl1Decoder`] with [`MAX_TL1_MESSAGE_BYTES`].
    pub fn new() -> Self {
        Self {
            max_message_bytes: MAX_TL1_MESSAGE_BYTES,
        }
    }

    /// Creates a [`Tl1Decoder`] with an explicit per-message byte cap.
    pub fn with_max_bytes(max_message_bytes: usize) -> Self {
        Self { max_message_bytes }
    }

    /// Returns the configured message size cap.
    pub fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    /// Feeds incoming bytes and returns complete parsed [`Tl1Message`] frames.
    pub fn feed(&mut self, _bytes: &[u8]) -> Result<Vec<Tl1Message>, Tl1CodecError> {
        Err(Tl1CodecError::Malformed {
            reason: "WP1127: Tl1Decoder::feed stub".to_owned(),
        })
    }
}
