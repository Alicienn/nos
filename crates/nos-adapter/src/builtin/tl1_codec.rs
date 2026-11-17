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

/// Characters that cannot be part of the verb, TID, AID or CTAG blocks (they cannot be quoted there).
const IDENTIFIER_FORBIDDEN: [char; 5] = [';', ':', ',', '"', '\\'];

/// Checks one identifier block (verb, TID, AID, CTAG).
fn check_identifier(name: &str, value: &str) -> Result<(), Tl1CodecError> {
    if let Some(bad) = value
        .chars()
        .find(|c| c.is_control() || IDENTIFIER_FORBIDDEN.contains(c))
    {
        return Err(Tl1CodecError::InvalidValue {
            reason: format!("{name} holds the forbidden character {bad:?}"),
        });
    }
    Ok(())
}

/// Writes one parameter, between double quotes when it holds a delimiter or edge blanks.
fn push_parameter(out: &mut String, value: &str) -> Result<(), Tl1CodecError> {
    if value.chars().any(char::is_control) {
        return Err(Tl1CodecError::InvalidValue {
            reason: "parameter holds a control character".to_owned(),
        });
    }
    let edge_blank = value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']);
    let needs_quotes = edge_blank || value.contains([',', ':', ';', '"', '\\']);
    if !needs_quotes {
        out.push_str(value);
        return Ok(());
    }
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(())
}

/// Encodes a TL1 input command `VERB:TID:AID:CTAG:::PARAMS;`.
///
/// `params` are joined with `,` (`NAME=value` for name-defined parameters, plain values for
/// position-defined ones; an empty string keeps its position). A parameter holding `,` `:` `;` `"`
/// `\` or edge blanks is quoted, so a single unquoted `;` ends the command.
///
/// # Errors
///
/// [`Tl1CodecError::InvalidValue`] on a control character anywhere or a delimiter in the verb, TID,
/// AID or CTAG.
pub fn encode_command(
    verb: &str,
    tid: &str,
    aid: &str,
    ctag: &str,
    params: &[String],
) -> Result<String, Tl1CodecError> {
    check_identifier("verb", verb)?;
    check_identifier("TID", tid)?;
    check_identifier("AID", aid)?;
    check_identifier("CTAG", ctag)?;
    let mut out = String::with_capacity(verb.len() + tid.len() + aid.len() + ctag.len() + 16);
    for block in [verb, tid, aid, ctag] {
        out.push_str(block);
        out.push(':');
    }
    // Two empty general blocks sit between the CTAG and the parameters.
    out.push_str("::");
    for (index, param) in params.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_parameter(&mut out, param)?;
    }
    out.push(';');
    Ok(out)
}

/// Incremental bounded TL1 stream decoder.
///
/// A message ends at the first `;` or `>` outside a double-quoted string (inside quotes `\"` and
/// `\\` are escapes). A message larger than the cap raises [`Tl1CodecError::MessageTooLarge`] and
/// the decoder drops the input up to the next terminator.
#[derive(Debug, Default)]
pub struct Tl1Decoder {
    max_message_bytes: usize,
    /// Bytes of the message being received (terminator not included).
    buffer: Vec<u8>,
    in_quote: bool,
    escaped: bool,
    /// Dropping bytes up to the next terminator after an oversized message.
    resync: bool,
    /// Messages decoded in a chunk whose processing also produced an error.
    backlog: Vec<Tl1Message>,
}

impl Tl1Decoder {
    /// Creates a new [`Tl1Decoder`] with [`MAX_TL1_MESSAGE_BYTES`].
    pub fn new() -> Self {
        Self::with_max_bytes(MAX_TL1_MESSAGE_BYTES)
    }

    /// Creates a [`Tl1Decoder`] with an explicit per-message byte cap.
    pub fn with_max_bytes(max_message_bytes: usize) -> Self {
        Self {
            max_message_bytes,
            ..Self::default()
        }
    }

    /// Returns the configured message size cap.
    pub fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    fn reset_message(&mut self) {
        self.buffer.clear();
        self.in_quote = false;
        self.escaped = false;
    }

    /// Feeds incoming bytes and returns complete parsed [`Tl1Message`] frames.
    ///
    /// # Errors
    ///
    /// The first error met in the chunk (the faulty frame is consumed and the decoder stays
    /// usable). Messages decoded in the same chunk are kept and returned by the next call.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Tl1Message>, Tl1CodecError> {
        let mut messages = std::mem::take(&mut self.backlog);
        let mut first_error: Option<Tl1CodecError> = None;
        for &byte in bytes {
            if self.resync {
                // Quotes are not tracked here: the tail of an oversized message is garbage anyway.
                if byte == b';' || byte == b'>' {
                    self.resync = false;
                }
                continue;
            }
            if self.escaped {
                self.escaped = false;
            } else if self.in_quote && byte == b'\\' {
                self.escaped = true;
            } else if byte == b'"' {
                self.in_quote = !self.in_quote;
            } else if !self.in_quote && (byte == b';' || byte == b'>') {
                let body = std::mem::take(&mut self.buffer);
                self.reset_message();
                match parse_message(&body, char::from(byte)) {
                    Ok(message) => messages.push(message),
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
                continue;
            }
            if self.buffer.len() >= self.max_message_bytes {
                self.reset_message();
                self.resync = true;
                first_error.get_or_insert(Tl1CodecError::MessageTooLarge {
                    maximum: self.max_message_bytes,
                });
                continue;
            }
            self.buffer.push(byte);
        }
        match first_error {
            Some(error) => {
                self.backlog = messages;
                Err(error)
            }
            None => Ok(messages),
        }
    }
}

fn malformed(reason: &str) -> Tl1CodecError {
    Tl1CodecError::Malformed {
        reason: reason.to_owned(),
    }
}

/// Reads a quoted data line: content after the first `"` up to the closing one, escapes resolved.
fn unquote_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().skip(1);
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            '"' => break,
            other => out.push(other),
        }
    }
    out
}

/// Parses one complete message body (everything before the terminator).
fn parse_message(body: &[u8], terminator: char) -> Result<Tl1Message, Tl1CodecError> {
    let text = String::from_utf8_lossy(body);
    let mut lines = text
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .skip_while(|l| l.trim().is_empty());
    let header = lines.next().ok_or_else(|| malformed("empty message"))?;
    let tid = header
        .split_whitespace()
        .next()
        .ok_or_else(|| malformed("missing TID"))?
        .to_owned();
    let kind = lines
        .next()
        .ok_or_else(|| malformed("missing message kind line"))?;
    let tokens: Vec<&str> = kind.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or_default();

    let mut data: Vec<String> = Vec::new();
    // An unquoted first line is the error code of a DENY (kept as data otherwise).
    let mut plain_first: Option<String> = None;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('"') {
            data.push(unquote_line(trimmed));
        } else if let Some(comment) = trimmed
            .strip_prefix("/*")
            .and_then(|rest| rest.strip_suffix("*/"))
        {
            data.push(comment.trim().to_owned());
        } else if data.is_empty() && plain_first.is_none() {
            plain_first = Some(trimmed.to_owned());
        } else {
            data.push(trimmed.to_owned());
        }
    }

    if first == "M" {
        let ctag = tokens
            .get(1)
            .filter(|_| tokens.len() >= 3)
            .ok_or_else(|| malformed("response without CTAG or completion code"))?;
        let code = match tokens.get(2).copied() {
            Some("COMPLD") => Tl1CompletionCode::Completed,
            Some("DENY") => Tl1CompletionCode::Denied,
            Some("IP") => Tl1CompletionCode::InProgress,
            Some("PRTL") => Tl1CompletionCode::Partial,
            _ => return Err(malformed("unknown completion code")),
        };
        let mut error_code = None;
        if let Some(plain) = plain_first {
            let four_letters = plain.len() == 4 && plain.chars().all(|c| c.is_ascii_alphanumeric());
            if code == Tl1CompletionCode::Denied && four_letters {
                error_code = Some(plain);
            } else {
                data.insert(0, plain);
            }
        }
        return Ok(Tl1Message::Response {
            tid,
            ctag: (*ctag).to_owned(),
            code,
            error_code,
            lines: data,
            terminator,
        });
    }

    let severity = match first {
        "*C" => Tl1Severity::Critical,
        "**" => Tl1Severity::Major,
        "*^" => Tl1Severity::Minor,
        "A" => Tl1Severity::Autonomous,
        _ => return Err(malformed("unknown message kind")),
    };
    if tokens.len() < 3 {
        return Err(malformed("autonomous message without ATAG or output code"));
    }
    if let Some(plain) = plain_first {
        data.insert(0, plain);
    }
    Ok(Tl1Message::Autonomous {
        tid,
        atag: tokens.get(1).copied().unwrap_or_default().to_owned(),
        severity,
        output_code: tokens.get(2..).unwrap_or_default().join(" "),
        lines: data,
    })
}
