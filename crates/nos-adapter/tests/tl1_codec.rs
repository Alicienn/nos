//! Locked acceptance tests (WP1127T): the TL1 codec of `nos-adapter`
//! (`nos_adapter::builtin::tl1_codec`) and the TL1 simulator of the testkit
//! (`nos_testkit::sim_tl1`).
//!
//! The commands, the verbs, the identifiers and the texts are generic and invented: no vendor
//! syntax. Every identifier, tag, credential and value is drawn at random at run time.
//!
//! Conventions chosen by these tests where the contract leaves room (also listed in the report):
//! - a command is `VERB:TID:AID:CTAG:::PARAMS;` (seven blocks separated by `:`, the two blocks after
//!   the CTAG being empty); `PARAMS` are the given strings joined with `,` (name-defined parameters
//!   are passed as `NAME=value`, position-defined ones as plain values, an empty string keeps its
//!   position); empty blocks keep their separators; a parameter holding `,` `:` `;` `"` `\` or
//!   leading or trailing blanks is written between double quotes (inside the quotes `"` and `\` are
//!   escaped by a `\`); a control character in any value, or a delimiter in the verb, the TID, the
//!   AID or the CTAG, is refused with `InvalidValue`;
//! - a message starts with a blank line, then a header line `   TID YY-MM-DD HH:MM:SS`; a response
//!   continues with `M  CTAG COMPLD|DENY|IP|PRTL`, an autonomous message with
//!   `*C|**|*^|A  ATAG REPT ALM|EVT`; the data lines are indented and written between double
//!   quotes (`\"` and `\\` escapes); the message ends with a line holding `;` (final) or `>`
//!   (more parts follow); a `;` or a `>` inside a quoted string never ends a message;
//! - the decoded `lines` hold the data lines without their surrounding quotes and with the escapes
//!   resolved (commas are kept); for `DENY` the first line after the header is the four-letter
//!   error code (`error_code`) and the `/* text */` comment is returned, trimmed and without its
//!   delimiters, as one entry of `lines`;
//! - an error consumes the faulty frame: the next valid message is decoded normally; there is no
//!   pending-command table in the decoder, so the "unknown CTAG" case covered here is a header
//!   whose CTAG is missing or whose completion code is unknown;
//! - the simulator is an SSH server (it has no plain TCP framing): its TCP listen address answers
//!   with an SSH identification line, and the TL1 dialogue runs on a `shell` channel after a
//!   password authentication with the configured user and password (the TL1 login `ACT-USER` is
//!   the real authentication, the SSH layer accepts the same credentials);
//! - the TL1 login is `ACT-USER:TID:USER:CTAG:::PASSWORD;`, the logout `CANC-USER:TID:USER:CTAG;`;
//! - the keys of `initial_inventory` are `VERB:AID` (for example `RTRV-PORT:FAC-1`), the values are
//!   the data lines (the simulator writes them between double quotes); `ENT-<MOD>`, `ED-<MOD>` and
//!   `DLT-<MOD>` on an AID create, change and delete an entity whose `RTRV-<MOD>` data line holds the
//!   AID and the parameters given last; `ED` or `RTRV` of an unknown entity is answered `DENY`.
//!
//! Waits are on events with a wide guard delay, never on a measured duration.

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_adapter::builtin::tl1_codec::{
    MAX_TL1_MESSAGE_BYTES, Tl1CodecError, Tl1CompletionCode, Tl1Decoder, Tl1Message, Tl1Severity,
    encode_command,
};
use nos_testkit::sim_tl1::{SimTl1, SimTl1Config, SimTl1Handle, SimulatedFailure};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};
use russh::client::{self, Msg};
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg};
use tokio::io::AsyncReadExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);

/// Number of `:`-separated blocks of an encoded command.
const COMMAND_BLOCKS: usize = 7;

// ------------------------------------------------------------------ helpers

/// `n` random bytes rendered in lowercase hexadecimal (system random source).
fn hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// `n` random bytes rendered in uppercase hexadecimal.
fn upper(n: usize) -> R<String> {
    Ok(hex(n)?.to_uppercase())
}

/// A random numeric CTAG or ATAG (six digits, never starting with 0).
fn tag() -> R<String> {
    let digits = hex(4)?;
    let value = u32::from_str_radix(&digits, 16)? % 900_000 + 100_000;
    Ok(value.to_string())
}

/// A random target identifier.
fn tid() -> R<String> {
    Ok(format!("NE{}", upper(3)?))
}

/// A random access identifier.
fn aid() -> R<String> {
    Ok(format!("FAC-{}", upper(3)?))
}

/// Awaits `fut` with the guard delay, so a hang becomes a failure.
async fn guard<F: Future>(fut: F) -> R<F::Output> {
    tokio::time::timeout(GUARD, fut)
        .await
        .map_err(|_| "guard delay elapsed".into())
}

/// A message header followed by `body` lines and the `terminator`.
fn frame(eol: &str, tid: &str, kind: &str, body: &[&str], terminator: char) -> String {
    let mut text = format!("{eol}{eol}   {tid} 26-11-17 12:00:00{eol}{kind}{eol}");
    for line in body {
        text.push_str("   ");
        text.push_str(line);
        text.push_str(eol);
    }
    text.push(terminator);
    text
}

/// Decodes `bytes` fed at once; exactly one message is expected.
fn decode_one(bytes: &[u8]) -> R<Tl1Message> {
    let mut decoder = Tl1Decoder::new();
    let mut messages = decoder.feed(bytes)?;
    if messages.len() != 1 {
        return Err(format!("expected one message, got {}", messages.len()).into());
    }
    Ok(messages.remove(0))
}

/// Splits `text` on the `separator` characters that are outside double quotes.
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

/// Removes the quote delimiters of `text` and resolves the escapes inside the quotes.
fn unquote(text: &str) -> String {
    let mut out = String::new();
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

/// An encoded command read back by an independent parser: `(verb, tid, aid, ctag, params)`.
type ReadCommand = (String, String, String, String, Vec<String>);

/// Reads an encoded command back (independent of the codec under test).
fn read_command(text: &str) -> Result<ReadCommand, String> {
    let body = text
        .strip_suffix(';')
        .ok_or_else(|| format!("no final semicolon in {text:?}"))?;
    if split_unquoted(body, ';').len() != 1 {
        return Err(format!("unquoted semicolon before the end in {text:?}"));
    }
    let blocks = split_unquoted(body, ':');
    if blocks.len() != COMMAND_BLOCKS {
        return Err(format!(
            "expected {COMMAND_BLOCKS} blocks, got {} in {text:?}",
            blocks.len()
        ));
    }
    let params = if blocks[6].is_empty() {
        Vec::new()
    } else {
        split_unquoted(&blocks[6], ',')
            .iter()
            .map(|p| unquote(p))
            .collect()
    };
    Ok((
        blocks[0].clone(),
        blocks[1].clone(),
        blocks[2].clone(),
        blocks[3].clone(),
        params,
    ))
}

/// The proptest runner used by the property tests (no regression file written).
fn runner(cases: u32) -> TestRunner {
    TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    })
}

// ------------------------------------------------------------------ codec: commands

#[test]
fn tl1c_encodes_an_input_command_with_all_blocks_and_the_semicolon() -> R {
    // exigence: NSO-DEVICE-ARBRE-11
    let (t, a, c) = (tid()?, aid()?, tag()?);
    let (p1, p2) = (hex(3)?, hex(3)?);
    let encoded = encode_command("RTRV-PORT", &t, &a, &c, &[p1.clone(), p2.clone()])?;
    assert_eq!(encoded, format!("RTRV-PORT:{t}:{a}:{c}:::{p1},{p2};"));
    assert!(encoded.ends_with(';'));
    assert_eq!(encoded.matches(';').count(), 1);
    Ok(())
}

#[test]
fn tl1c_encodes_empty_blocks_with_their_separators() -> R {
    // exigence: NSO-DEVICE-ARBRE-11
    let (t, a, c) = (tid()?, aid()?, tag()?);
    assert_eq!(
        encode_command("ACT-TEST", &t, "", &c, &[])?,
        format!("ACT-TEST:{t}::{c}:::;")
    );
    assert_eq!(
        encode_command("ACT-TEST", "", &a, &c, &[])?,
        format!("ACT-TEST::{a}:{c}:::;")
    );
    assert_eq!(
        encode_command("ACT-TEST", "", "", &c, &[])?,
        format!("ACT-TEST:::{c}:::;")
    );
    Ok(())
}

#[test]
fn tl1c_refuses_control_characters_and_semicolons_in_values() -> R {
    // exigence: BRIEF-SEC-1
    let (t, a, c) = (tid()?, aid()?, tag()?);
    let h = hex(3)?;
    // Control characters are refused everywhere.
    for bad in ["\n", "\r", "\0", "\u{1b}", "\u{7f}"] {
        let value = format!("a{bad}{h}");
        let refused = encode_command("ED-PORT", &t, &a, &c, std::slice::from_ref(&value));
        assert!(
            matches!(refused, Err(Tl1CodecError::InvalidValue { .. })),
            "control character {bad:?} must be refused, got {refused:?}"
        );
    }
    // Delimiters cannot be quoted in the identifier blocks: they are refused.
    for bad in [";", ":", ",", "\n"] {
        let value = format!("X{bad}{h}");
        for refused in [
            encode_command(&value, &t, &a, &c, &[]),
            encode_command("ED-PORT", &value, &a, &c, &[]),
            encode_command("ED-PORT", &t, &value, &c, &[]),
            encode_command("ED-PORT", &t, &a, &value, &[]),
        ] {
            assert!(
                matches!(refused, Err(Tl1CodecError::InvalidValue { .. })),
                "delimiter {bad:?} in an identifier must be refused, got {refused:?}"
            );
        }
    }
    // In a parameter value the delimiters are quoted: one single unquoted semicolon, at the end.
    for value in [
        format!("a;{h}"),
        format!("a:{h}"),
        format!("a,{h}"),
        format!("a\"{h}"),
        format!("a\\{h}"),
        format!(" {h} "),
    ] {
        let encoded = encode_command("ED-PORT", &t, &a, &c, std::slice::from_ref(&value))?;
        let (verb, rt, ra, rc, params) = read_command(&encoded)?;
        assert_eq!(
            (verb.as_str(), rt.as_str(), ra.as_str(), rc.as_str()),
            ("ED-PORT", t.as_str(), a.as_str(), c.as_str())
        );
        assert_eq!(params, vec![value]);
    }
    Ok(())
}

#[test]
fn tl1c_name_defined_and_position_defined_parameters() -> R {
    // exigence: NSO-DEVICE-ARBRE-11
    let (t, a, c) = (tid()?, aid()?, tag()?);
    let (x, y) = (hex(3)?, hex(3)?);
    let named = encode_command(
        "ED-PORT",
        &t,
        &a,
        &c,
        &[format!("PORT={x}"), format!("MODE={y}")],
    )?;
    assert_eq!(named, format!("ED-PORT:{t}:{a}:{c}:::PORT={x},MODE={y};"));
    let positional = encode_command("ED-PORT", &t, &a, &c, &[x.clone(), y.clone()])?;
    assert_eq!(positional, format!("ED-PORT:{t}:{a}:{c}:::{x},{y};"));
    // An empty string keeps its position.
    let gaps = encode_command(
        "ED-PORT",
        &t,
        &a,
        &c,
        &[x.clone(), String::new(), y.clone()],
    )?;
    assert_eq!(gaps, format!("ED-PORT:{t}:{a}:{c}:::{x},,{y};"));
    // A name-defined value holding a comma is quoted and read back whole.
    let value = format!("NAME={x},{y}");
    let quoted = encode_command("ED-PORT", &t, &a, &c, std::slice::from_ref(&value))?;
    assert_eq!(read_command(&quoted)?.4, vec![value]);
    Ok(())
}

#[test]
fn tl1c_encode_then_parse_round_trip() {
    // exigence: BRIEF-TEST-2
    let strategy = (
        "[A-Z]{3,5}-[A-Z]{2,4}",
        "[A-Z][A-Z0-9-]{0,8}",
        "[A-Z0-9-]{0,8}",
        "[0-9]{1,6}",
        proptest::collection::vec("[ -~é]{0,12}", 0..5),
    );
    let mut runner = runner(128);
    let outcome = runner.run(&strategy, |(verb, t, a, c, params)| {
        prop_assume!(params != vec![String::new()]);
        let encoded = encode_command(&verb, &t, &a, &c, &params)
            .map_err(|e| TestCaseError::fail(format!("encode failed: {e}")))?;
        let read = read_command(&encoded).map_err(TestCaseError::fail)?;
        prop_assert_eq!(read, (verb, t, a, c, params));
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// ------------------------------------------------------------------ codec: responses

#[test]
fn tl1c_parses_a_complete_response_with_ctag_and_data_lines() -> R {
    // exigence: NSO-DEVICE-ARBRE-11
    let (t, c) = (tid()?, tag()?);
    let (l1, l2) = (
        format!("{},IS,{}", aid()?, hex(3)?),
        format!("{},OOS,{}", aid()?, hex(3)?),
    );
    for eol in ["\r\n", "\n"] {
        let text = frame(
            eol,
            &t,
            &format!("M  {c} COMPLD"),
            &[&format!("\"{l1}\""), &format!("\"{l2}\"")],
            ';',
        );
        let message = decode_one(text.as_bytes())?;
        assert_eq!(
            message,
            Tl1Message::Response {
                tid: t.clone(),
                ctag: c.clone(),
                code: Tl1CompletionCode::Completed,
                error_code: None,
                lines: vec![l1.clone(), l2.clone()],
                terminator: ';',
            }
        );
    }
    Ok(())
}

#[test]
fn tl1c_parses_a_denied_response_with_error_code_and_text() -> R {
    // exigence: NSO-TXN-ATOMIQUE-02
    let (t, c) = (tid()?, tag()?);
    let comment = format!("bad {}", hex(4)?);
    let text = frame(
        "\r\n",
        &t,
        &format!("M  {c} DENY"),
        &["IDNV", &format!("/* {comment} */")],
        ';',
    );
    assert_eq!(
        decode_one(text.as_bytes())?,
        Tl1Message::Response {
            tid: t,
            ctag: c,
            code: Tl1CompletionCode::Denied,
            error_code: Some("IDNV".to_owned()),
            lines: vec![comment],
            terminator: ';',
        }
    );
    Ok(())
}

#[test]
fn tl1c_parses_in_progress_and_partial_responses() -> R {
    // exigence: NSO-DEVICE-ARBRE-11
    let (t, c) = (tid()?, tag()?);
    let (l1, l2) = (hex(4)?, hex(4)?);
    let in_progress = frame("\n", &t, &format!("M  {c} IP"), &[], ';');
    assert_eq!(
        decode_one(in_progress.as_bytes())?,
        Tl1Message::Response {
            tid: t.clone(),
            ctag: c.clone(),
            code: Tl1CompletionCode::InProgress,
            error_code: None,
            lines: Vec::new(),
            terminator: ';',
        }
    );
    // A retrieval in two parts: `>` ends the first one, `;` the last one.
    let mut stream = frame(
        "\n",
        &t,
        &format!("M  {c} PRTL"),
        &[&format!("\"{l1}\"")],
        '>',
    );
    stream.push_str(&frame(
        "\n",
        &t,
        &format!("M  {c} COMPLD"),
        &[&format!("\"{l2}\"")],
        ';',
    ));
    let mut decoder = Tl1Decoder::new();
    let messages = decoder.feed(stream.as_bytes())?;
    assert_eq!(
        messages,
        vec![
            Tl1Message::Response {
                tid: t.clone(),
                ctag: c.clone(),
                code: Tl1CompletionCode::Partial,
                error_code: None,
                lines: vec![l1],
                terminator: '>',
            },
            Tl1Message::Response {
                tid: t,
                ctag: c,
                code: Tl1CompletionCode::Completed,
                error_code: None,
                lines: vec![l2],
                terminator: ';',
            },
        ]
    );
    Ok(())
}

#[test]
fn tl1c_parses_autonomous_messages_with_atag_and_severity() -> R {
    // exigence: NSO-DEVICE-NOTIF-02
    let cases = [
        ("*C ", Tl1Severity::Critical, "REPT ALM"),
        ("** ", Tl1Severity::Major, "REPT ALM"),
        ("*^ ", Tl1Severity::Minor, "REPT ALM"),
        ("A  ", Tl1Severity::Autonomous, "REPT EVT"),
    ];
    for (prefix, severity, output_code) in cases {
        let (t, atag) = (tid()?, tag()?);
        let line = format!("{},{},{}", aid()?, upper(2)?, hex(3)?);
        let text = frame(
            "\r\n",
            &t,
            &format!("{prefix}{atag} {output_code}"),
            &[&format!("\"{line}\"")],
            ';',
        );
        assert_eq!(
            decode_one(text.as_bytes())?,
            Tl1Message::Autonomous {
                tid: t,
                atag,
                severity,
                output_code: output_code.to_owned(),
                lines: vec![line],
            },
            "prefix {prefix:?}"
        );
    }
    Ok(())
}

#[test]
fn tl1c_parses_quoted_strings_with_escaped_quotes_and_commas() -> R {
    // exigence: NSO-DEVICE-ARBRE-11
    let (t, c) = (tid()?, tag()?);
    let (a, b) = (hex(3)?, hex(3)?);
    let text = frame(
        "\n",
        &t,
        &format!("M  {c} COMPLD"),
        &[
            &format!(r#""NAME=\"{a},{b}\",MODE=1""#),
            // A terminator inside a quoted string does not end the message.
            &format!(r#""{a};{b}>{a}""#),
            &format!(r#""path\\{a}""#),
        ],
        ';',
    );
    assert_eq!(
        decode_one(text.as_bytes())?,
        Tl1Message::Response {
            tid: t,
            ctag: c,
            code: Tl1CompletionCode::Completed,
            error_code: None,
            lines: vec![
                format!(r#"NAME="{a},{b}",MODE=1"#),
                format!("{a};{b}>{a}"),
                format!(r"path\{a}"),
            ],
            terminator: ';',
        }
    );
    Ok(())
}

// ------------------------------------------------------------------ codec: stream decoding

#[test]
fn tl1c_stream_decoder_splits_messages_on_the_terminator_across_chunks() -> R {
    // exigence: BRIEF-TEST-7
    let (t, c1, c2, atag) = (tid()?, tag()?, tag()?, tag()?);
    let accent = format!("caf\u{e9}-{}", hex(2)?);
    let stream = [
        frame(
            "\r\n",
            &t,
            &format!("M  {c1} COMPLD"),
            &[&format!("\"{accent}\"")],
            ';',
        ),
        frame(
            "\r\n",
            &t,
            &format!("*C {atag} REPT ALM"),
            &[&format!("\"{}\"", hex(3)?)],
            ';',
        ),
        frame("\r\n", &t, &format!("M  {c2} DENY"), &["ICNV"], ';'),
    ]
    .concat();
    let bytes = stream.as_bytes();

    let mut whole = Tl1Decoder::new();
    let reference = whole.feed(bytes)?;
    assert_eq!(reference.len(), 3);
    assert!(matches!(
        &reference[0],
        Tl1Message::Response { ctag, lines, .. } if *ctag == c1 && *lines == vec![accent.clone()]
    ));
    assert!(matches!(&reference[1], Tl1Message::Autonomous { atag: a, .. } if *a == atag));
    assert!(matches!(
        &reference[2],
        Tl1Message::Response { ctag, code: Tl1CompletionCode::Denied, .. } if *ctag == c2
    ));

    // Any chunking (down to one byte, which also splits the multi-byte character) gives the same.
    for size in [1usize, 2, 3, 5, 8, 13, 100] {
        let mut decoder = Tl1Decoder::new();
        let mut collected = Vec::new();
        for chunk in bytes.chunks(size) {
            collected.extend(decoder.feed(chunk)?);
        }
        assert_eq!(collected, reference, "chunk size {size}");
    }

    // Nothing is returned before the terminator, the message comes with it.
    let mut decoder = Tl1Decoder::new();
    let first = frame("\n", &t, &format!("M  {c1} COMPLD"), &[], ';');
    let (head, last) = first.split_at(first.len() - 1);
    assert!(decoder.feed(head.as_bytes())?.is_empty());
    assert_eq!(decoder.feed(last.as_bytes())?.len(), 1);
    Ok(())
}

#[test]
fn tl1c_message_size_limit_is_enforced() -> R {
    // exigence: BRIEF-SEC-1
    assert_eq!(Tl1Decoder::with_max_bytes(128).max_message_bytes(), 128);
    assert_eq!(Tl1Decoder::new().max_message_bytes(), MAX_TL1_MESSAGE_BYTES);
    let (t, c) = (tid()?, tag()?);
    let valid = frame("\n", &t, &format!("M  {c} COMPLD"), &["\"ok\""], ';');
    assert!(valid.len() < 128, "the valid message must fit the limit");

    // Under the limit and unterminated: still waiting, not an error.
    let mut decoder = Tl1Decoder::with_max_bytes(128);
    assert!(decoder.feed(&[b'x'; 100])?.is_empty());

    // Over the limit without terminator: typed error, then the tail up to the terminator is dropped.
    let mut decoder = Tl1Decoder::with_max_bytes(128);
    let error = decoder.feed(&[b'x'; 300]);
    assert_eq!(error, Err(Tl1CodecError::MessageTooLarge { maximum: 128 }));
    let tail = format!("zz;{valid}");
    let messages = decoder.feed(tail.as_bytes())?;
    assert_eq!(messages.len(), 1);
    assert!(matches!(&messages[0], Tl1Message::Response { ctag, .. } if *ctag == c));

    // Over the limit even when the terminator is in the same chunk.
    let mut decoder = Tl1Decoder::with_max_bytes(128);
    let mut oversized = vec![b'y'; 300];
    oversized.push(b';');
    assert_eq!(
        decoder.feed(&oversized),
        Err(Tl1CodecError::MessageTooLarge { maximum: 128 })
    );
    let messages = decoder.feed(valid.as_bytes())?;
    assert_eq!(messages.len(), 1);
    Ok(())
}

#[test]
fn tl1c_unknown_ctag_response_is_an_error() -> R {
    // exigence: NSO-DEVICE-ARBRE-11
    let (t, c) = (tid()?, tag()?);
    let valid = frame("\n", &t, &format!("M  {c} COMPLD"), &["\"ok\""], ';');
    let faulty = [
        // CTAG missing.
        frame("\n", &t, "M  COMPLD", &[], ';'),
        // Unknown completion code.
        frame("\n", &t, &format!("M  {} WHATEVER", tag()?), &[], ';'),
    ];
    for text in faulty {
        let mut decoder = Tl1Decoder::new();
        let result = decoder.feed(text.as_bytes());
        assert!(
            matches!(
                result,
                Err(Tl1CodecError::Malformed { .. } | Tl1CodecError::UnknownCtag { .. })
            ),
            "{text:?} gave {result:?}"
        );
        // The faulty frame is consumed: the next response keeps its own CTAG.
        let messages = decoder.feed(valid.as_bytes())?;
        assert_eq!(messages.len(), 1);
        assert!(matches!(&messages[0], Tl1Message::Response { ctag, .. } if *ctag == c));
    }
    Ok(())
}

#[test]
fn tl1c_invalid_utf8_is_decoded_lossily_and_safely() -> R {
    // exigence: BRIEF-TEST-7
    let (t, c) = (tid()?, tag()?);
    let mut bytes = frame("\n", &t, &format!("M  {c} COMPLD"), &[], ';').into_bytes();
    // Insert a data line holding invalid UTF-8 (a lone 0xFF and a truncated sequence) before `;`.
    bytes.pop();
    bytes.extend_from_slice(b"   \"ab\xFF\xC3cd\"\n;");
    let message = decode_one(&bytes)?;
    assert_eq!(
        message,
        Tl1Message::Response {
            tid: t,
            ctag: c,
            code: Tl1CompletionCode::Completed,
            error_code: None,
            lines: vec!["ab\u{fffd}\u{fffd}cd".to_owned()],
            terminator: ';',
        }
    );
    Ok(())
}

#[test]
fn tl1c_decoder_never_panics_on_random_input() -> R {
    // exigence: BRIEF-TEST-7
    const MAX: usize = 512;
    let (t, c) = (tid()?, tag()?);
    let valid = frame("\n", &t, &format!("M  {c} COMPLD"), &["\"ok\""], ';');
    // The decoder really decodes before and after the noise: a stub that always fails is caught.
    let mut sanity = Tl1Decoder::with_max_bytes(MAX);
    assert_eq!(sanity.feed(valid.as_bytes())?.len(), 1);

    let byte = prop_oneof![
        any::<u8>(),
        Just(b';'),
        Just(b'>'),
        Just(b'"'),
        Just(b'\n'),
        Just(b'\\'),
        Just(b'M'),
    ];
    let strategy = (
        proptest::collection::vec(byte, 0..3000),
        proptest::collection::vec(1usize..64, 1..20),
    );
    let mut runner = runner(128);
    let outcome = runner.run(&strategy, |(input, sizes)| {
        let mut decoder = Tl1Decoder::with_max_bytes(MAX);
        let first = decoder
            .feed(valid.as_bytes())
            .map_err(|e| TestCaseError::fail(format!("valid message refused: {e}")))?;
        prop_assert_eq!(first.len(), 1);
        let mut rest = input.as_slice();
        let mut index = 0;
        while !rest.is_empty() {
            let size = sizes[index % sizes.len()].min(rest.len());
            let (chunk, tail) = rest.split_at(size);
            rest = tail;
            index += 1;
            if let Ok(messages) = decoder.feed(chunk) {
                for message in messages {
                    let lines = match message {
                        Tl1Message::Response { lines, .. }
                        | Tl1Message::Autonomous { lines, .. } => lines,
                    };
                    // A lossy replacement character is 3 bytes for 1 invalid byte.
                    let total: usize = lines.iter().map(String::len).sum();
                    prop_assert!(total <= MAX * 3, "decoded {total} bytes");
                }
            }
        }
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
    Ok(())
}

// ------------------------------------------------------------------ simulator: client

struct Observer {
    fingerprint: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Observer {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key
            && let Ok(mut seen) = self.fingerprint.lock()
        {
            *seen = Some(key.fingerprint(HashAlg::Sha256).to_string());
        }
        Ok(true)
    }
}

/// A TL1 session over an SSH `shell` channel.
struct Session {
    handle: client::Handle<Observer>,
    channel: Channel<Msg>,
    buffer: String,
    fingerprint: Arc<Mutex<Option<String>>>,
}

/// End offset of the first message of `buffer` (the line holding only `;` or `>`).
fn message_end(buffer: &str) -> Option<usize> {
    let mut offset = 0;
    for line in buffer.split_inclusive('\n') {
        offset += line.len();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == ";" || trimmed == ">" {
            return Some(offset);
        }
    }
    None
}

impl Session {
    /// Opens an SSH session with the configured user and password and a `shell` channel.
    async fn open(sim: &SimTl1Handle, user: &str, password: &str) -> R<Session> {
        let fingerprint = Arc::new(Mutex::new(None));
        let observer = Observer {
            fingerprint: Arc::clone(&fingerprint),
        };
        let mut handle = guard(client::connect(
            Arc::new(client::Config::default()),
            sim.address(),
            observer,
        ))
        .await??;
        let outcome = guard(handle.authenticate_password(user, password)).await??;
        if !outcome.success() {
            return Err("SSH authentication refused".into());
        }
        let channel = guard(handle.channel_open_session()).await??;
        guard(channel.request_shell(true)).await??;
        Ok(Session {
            handle,
            channel,
            buffer: String::new(),
            fingerprint,
        })
    }

    /// The host key fingerprint seen by the client.
    fn seen_fingerprint(&self) -> R<String> {
        let seen = self.fingerprint.lock().map_err(|_| "poisoned lock")?;
        seen.clone().ok_or_else(|| "no host key seen".into())
    }

    /// Reads the next complete TL1 message.
    async fn read_message(&mut self) -> R<String> {
        loop {
            if let Some(end) = message_end(&self.buffer) {
                let message: String = self.buffer.drain(..end).collect();
                return Ok(message);
            }
            match guard(self.channel.wait()).await? {
                Some(ChannelMsg::Data { data }) => {
                    self.buffer.push_str(&String::from_utf8_lossy(&data));
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    return Err(format!("channel closed, buffer: {:?}", self.buffer).into());
                }
                Some(_) => {}
            }
        }
    }

    /// Sends a command and reads the answer.
    async fn command(&mut self, text: &str) -> R<String> {
        guard(self.channel.data(text.as_bytes())).await??;
        self.read_message().await
    }

    /// Waits for the server to close the channel.
    async fn wait_closed(&mut self) -> R {
        loop {
            match guard(self.channel.wait()).await? {
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return Ok(()),
                Some(_) => {}
            }
        }
    }

    /// Ends the SSH connection.
    async fn disconnect(self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "end of test", "en")
            .await;
    }
}

/// Everything a simulator test needs.
struct Fixture {
    sim: SimTl1Handle,
    tid: String,
    user: String,
    password: String,
}

impl Fixture {
    async fn start(inventory: BTreeMap<String, Vec<String>>) -> R<Fixture> {
        let (tid, user, password) = (tid()?, format!("u{}", hex(3)?), format!("p{}", hex(6)?));
        let sim = SimTl1::start(SimTl1Config {
            tid: tid.clone(),
            username: user.clone(),
            password: password.clone(),
            initial_inventory: inventory,
        })
        .await?;
        Ok(Fixture {
            sim,
            tid,
            user,
            password,
        })
    }

    /// A session with the TL1 login done.
    async fn logged_in(&self) -> R<Session> {
        let mut session = Session::open(&self.sim, &self.user, &self.password).await?;
        let ctag = tag()?;
        let answer = session
            .command(&format!(
                "ACT-USER:{}:{}:{ctag}:::{};",
                self.tid, self.user, self.password
            ))
            .await?;
        assert!(answer.contains(&format!("M  {ctag} COMPLD")), "{answer:?}");
        Ok(session)
    }

    fn cmd(&self, verb: &str, aid: &str, ctag: &str, params: &str) -> String {
        format!("{verb}:{}:{aid}:{ctag}:::{params};", self.tid)
    }
}

/// The four-letter code on the line after the `DENY` header.
fn deny_code(answer: &str) -> Option<String> {
    let line = answer
        .lines()
        .map(str::trim)
        .skip_while(|l| !l.contains("DENY"))
        .nth(1)?;
    (line.len() == 4 && line.chars().all(|c| c.is_ascii_uppercase())).then(|| line.to_owned())
}

// ------------------------------------------------------------------ simulator: tests

#[tokio::test]
async fn tl1s_sim_login_and_logout() -> R {
    // exigence: BRIEF-TEST-4
    let fx = Fixture::start(BTreeMap::new()).await?;
    let mut session = Session::open(&fx.sim, &fx.user, &fx.password).await?;

    // Wrong password: denied, and the session stays usable.
    let bad = tag()?;
    let denied = session
        .command(&format!(
            "ACT-USER:{}:{}:{bad}:::wrong{};",
            fx.tid,
            fx.user,
            hex(4)?
        ))
        .await?;
    assert!(denied.contains(&format!("M  {bad} DENY")), "{denied:?}");
    assert!(deny_code(&denied).is_some(), "{denied:?}");

    // Right password: completed, the answer carries the TID.
    let good = tag()?;
    let accepted = session
        .command(&format!(
            "ACT-USER:{}:{}:{good}:::{};",
            fx.tid, fx.user, fx.password
        ))
        .await?;
    assert!(
        accepted.contains(&format!("M  {good} COMPLD")),
        "{accepted:?}"
    );
    assert!(accepted.contains(&fx.tid), "{accepted:?}");

    // Logout: completed, then the session is closed.
    let out = tag()?;
    let closed = session
        .command(&format!("CANC-USER:{}:{}:{out};", fx.tid, fx.user))
        .await?;
    assert!(closed.contains(&format!("M  {out} COMPLD")), "{closed:?}");
    session.wait_closed().await?;
    assert!(session.buffer.trim().is_empty(), "{:?}", session.buffer);
    session.disconnect().await;
    fx.sim.stop().await;
    Ok(())
}

#[tokio::test]
async fn tl1s_sim_rtrv_returns_data_blocks_from_its_resources() -> R {
    // exigence: BRIEF-TEST-4
    let (a, other) = (aid()?, aid()?);
    let lines: Vec<String> = (0..3)
        .map(|i| Ok(format!("{a},SLOT-{i},{}", hex(3)?)))
        .collect::<R<_>>()?;
    let hidden = format!("{other},{}", hex(4)?);
    let inventory = BTreeMap::from([
        (format!("RTRV-PORT:{a}"), lines.clone()),
        (format!("RTRV-PORT:{other}"), vec![hidden.clone()]),
    ]);
    let fx = Fixture::start(inventory).await?;
    let mut session = fx.logged_in().await?;
    let ctag = tag()?;
    let answer = session.command(&fx.cmd("RTRV-PORT", &a, &ctag, "")).await?;
    assert!(answer.contains(&format!("M  {ctag} COMPLD")), "{answer:?}");
    let mut from = 0;
    for line in &lines {
        let quoted = format!("\"{line}\"");
        let position = answer[from..]
            .find(&quoted)
            .ok_or_else(|| format!("{quoted} missing or out of order in {answer:?}"))?;
        from += position + quoted.len();
    }
    assert!(!answer.contains(&hidden), "{answer:?}");
    assert!(answer.trim_end().ends_with(';'));
    session.disconnect().await;
    fx.sim.stop().await;
    Ok(())
}

#[tokio::test]
async fn tl1s_sim_ent_ed_dlt_update_its_state_and_answer_complete() -> R {
    // exigence: BRIEF-TEST-4
    let fx = Fixture::start(BTreeMap::new()).await?;
    let mut session = fx.logged_in().await?;
    let a = aid()?;
    let (v1, v2) = (format!("v{}", hex(4)?), format!("w{}", hex(4)?));

    // ED of an entity that does not exist is denied.
    let c0 = tag()?;
    let missing = session.command(&fx.cmd("ED-PORT", &a, &c0, &v1)).await?;
    assert!(missing.contains(&format!("M  {c0} DENY")), "{missing:?}");

    let c1 = tag()?;
    let created = session.command(&fx.cmd("ENT-PORT", &a, &c1, &v1)).await?;
    assert!(created.contains(&format!("M  {c1} COMPLD")), "{created:?}");
    let c2 = tag()?;
    let read = session.command(&fx.cmd("RTRV-PORT", &a, &c2, "")).await?;
    assert!(read.contains(&a) && read.contains(&v1), "{read:?}");

    let c3 = tag()?;
    let edited = session.command(&fx.cmd("ED-PORT", &a, &c3, &v2)).await?;
    assert!(edited.contains(&format!("M  {c3} COMPLD")), "{edited:?}");
    let c4 = tag()?;
    let read = session.command(&fx.cmd("RTRV-PORT", &a, &c4, "")).await?;
    assert!(read.contains(&v2) && !read.contains(&v1), "{read:?}");

    let c5 = tag()?;
    let deleted = session.command(&fx.cmd("DLT-PORT", &a, &c5, "")).await?;
    assert!(deleted.contains(&format!("M  {c5} COMPLD")), "{deleted:?}");
    let c6 = tag()?;
    let gone = session.command(&fx.cmd("RTRV-PORT", &a, &c6, "")).await?;
    assert!(!gone.contains(&v2), "{gone:?}");
    session.disconnect().await;
    fx.sim.stop().await;
    Ok(())
}

#[tokio::test]
async fn tl1s_sim_deny_injection_and_unknown_verb() -> R {
    // exigence: BRIEF-TEST-6
    let fx = Fixture::start(BTreeMap::new()).await?;
    let mut session = fx.logged_in().await?;
    let a = aid()?;
    let comment = format!("injected {}", hex(3)?);

    fx.sim
        .inject(SimulatedFailure::Deny {
            code: "SROF".to_owned(),
            comment: Some(comment.clone()),
        })
        .await;
    let c1 = tag()?;
    let denied = session.command(&fx.cmd("RTRV-PORT", &a, &c1, "")).await?;
    assert!(denied.contains(&format!("M  {c1} DENY")), "{denied:?}");
    assert_eq!(deny_code(&denied).as_deref(), Some("SROF"), "{denied:?}");
    assert!(denied.contains(&comment), "{denied:?}");

    // The injection applies to one command only.
    let c2 = tag()?;
    let next = session.command(&fx.cmd("RTRV-PORT", &a, &c2, "")).await?;
    assert!(!next.contains("SROF"), "{next:?}");
    assert!(next.contains(&format!("M  {c2} ")), "{next:?}");

    // A verb the simulator does not know is denied with a four-letter code.
    let c3 = tag()?;
    let unknown = session.command(&fx.cmd("FROB-THING", &a, &c3, "")).await?;
    assert!(unknown.contains(&format!("M  {c3} DENY")), "{unknown:?}");
    assert!(deny_code(&unknown).is_some(), "{unknown:?}");
    session.disconnect().await;
    fx.sim.stop().await;
    Ok(())
}

#[tokio::test]
async fn tl1s_sim_emits_autonomous_alarms_and_events() -> R {
    // exigence: BRIEF-TEST-4
    let fx = Fixture::start(BTreeMap::new()).await?;
    let mut session = fx.logged_in().await?;
    let (alarm, event) = (
        format!("{},MJ,{}", aid()?, hex(3)?),
        format!("{},{}", aid()?, hex(3)?),
    );

    fx.sim
        .emit_autonomous("REPT ALM", std::slice::from_ref(&alarm))
        .await?;
    let first = session.read_message().await?;
    fx.sim
        .emit_autonomous("REPT EVT", std::slice::from_ref(&event))
        .await?;
    let second = session.read_message().await?;

    let mut atags = Vec::new();
    for (message, code, payload) in [(&first, "REPT ALM", &alarm), (&second, "REPT EVT", &event)] {
        assert!(message.contains(&format!("\"{payload}\"")), "{message:?}");
        let header = message
            .lines()
            .find(|l| l.contains(code))
            .ok_or_else(|| format!("no {code} header in {message:?}"))?;
        let tokens: Vec<&str> = header.split_whitespace().collect();
        assert!(["*C", "**", "*^", "A"].contains(&tokens[0]), "{header:?}");
        assert_ne!(tokens[1], "REPT", "{header:?}");
        atags.push(tokens[1].to_owned());
    }
    assert_ne!(
        atags[0], atags[1],
        "each autonomous message has its own ATAG"
    );
    session.disconnect().await;
    fx.sim.stop().await;
    Ok(())
}

#[tokio::test]
async fn tl1s_sim_serves_tcp_and_ssh() -> R {
    // exigence: BRIEF-TEST-4
    let a = aid()?;
    let line = format!("{a},{}", hex(3)?);
    let fx = Fixture::start(BTreeMap::from([(
        format!("RTRV-PORT:{a}"),
        vec![line.clone()],
    )]))
    .await?;

    // TCP level: the listen address answers with an SSH identification line.
    let mut stream = guard(tokio::net::TcpStream::connect(fx.sim.address())).await??;
    let mut banner = Vec::new();
    while !banner.ends_with(b"\n") {
        let mut byte = [0u8; 1];
        let read = guard(stream.read(&mut byte)).await??;
        assert_eq!(read, 1, "connection closed before the banner end");
        banner.push(byte[0]);
    }
    assert!(banner.starts_with(b"SSH-2.0-"), "{banner:?}");
    drop(stream);

    // SSH level: same exchanges, and the host key is the advertised one.
    let mut session = fx.logged_in().await?;
    let ctag = tag()?;
    let answer = session.command(&fx.cmd("RTRV-PORT", &a, &ctag, "")).await?;
    assert!(answer.contains(&format!("M  {ctag} COMPLD")), "{answer:?}");
    assert!(answer.contains(&format!("\"{line}\"")), "{answer:?}");
    let advertised = fx.sim.host_key_fingerprint().to_owned();
    assert!(advertised.starts_with("SHA256:"), "{advertised:?}");
    assert_eq!(session.seen_fingerprint()?, advertised);
    session.disconnect().await;
    fx.sim.stop().await;
    Ok(())
}

#[tokio::test]
async fn tl1s_sim_journal_lists_commands_without_passwords() -> R {
    // exigence: BRIEF-SEC-5
    let fx = Fixture::start(BTreeMap::new()).await?;
    let mut session = fx.logged_in().await?;
    let (a, c1, c2) = (aid()?, tag()?, tag()?);
    let first = session.command(&fx.cmd("RTRV-PORT", &a, &c1, "")).await?;
    assert!(first.contains(&format!("M  {c1} ")), "{first:?}");
    let second = session.command(&fx.cmd("RTRV-EQPT", &a, &c2, "")).await?;
    assert!(second.contains(&format!("M  {c2} ")), "{second:?}");

    let journal = guard(async {
        loop {
            let entries = fx.sim.log().await;
            if entries.iter().any(|e| e.contains(&c2)) {
                return entries;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    let login = journal
        .iter()
        .position(|e| e.contains("ACT-USER"))
        .ok_or("ACT-USER missing from the journal")?;
    let retrieve = journal
        .iter()
        .position(|e| e.contains("RTRV-PORT") && e.contains(&c1))
        .ok_or("RTRV-PORT missing from the journal")?;
    let equipment = journal
        .iter()
        .position(|e| e.contains("RTRV-EQPT") && e.contains(&c2))
        .ok_or("RTRV-EQPT missing from the journal")?;
    assert!(login < retrieve && retrieve < equipment, "{journal:?}");
    assert!(
        journal.iter().all(|e| !e.contains(&fx.password)),
        "the password leaked into the journal: {journal:?}"
    );
    session.disconnect().await;
    fx.sim.stop().await;
    Ok(())
}
