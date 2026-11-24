//! Parser for hierarchical configuration blocks pasted into the interactive CLI.

use thiserror::Error;

const MAX_BLOCK_BYTES: usize = 1_048_576;
const MAX_BLOCK_DEPTH: usize = 256;
const MAX_BLOCK_STATEMENTS: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Eq)]
/// One assignment or explicit node from a hierarchical configuration block.
pub struct Statement {
    /// Node path, including list keys as separate words.
    pub path: Vec<String>,
    /// Assignment value in interactive CLI syntax, if present.
    pub value: Option<String>,
    /// Individual values when the assignment uses a bracketed leaf-list form.
    pub leaf_list_values: Option<Vec<String>>,
    /// One-based source line number.
    pub line: usize,
    /// Whether this node was written as an empty block.
    pub empty_block: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("line {line}: {message}")]
/// A syntax error in a pasted configuration block.
pub struct BlockError {
    /// One-based source line number.
    pub line: usize,
    /// Human-readable cause.
    pub message: String,
}

#[derive(Debug, Clone)]
struct Token {
    text: String,
    line: usize,
    kind: TokenKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Word,
    Open,
    Close,
    ListOpen,
    ListClose,
    Separator,
    EndLine,
}

fn tokenize(input: &str) -> Result<Vec<Token>, BlockError> {
    let mut tokens = Vec::new();
    let mut chars = input.char_indices().peekable();
    let mut line = 1usize;
    while let Some((_, ch)) = chars.next() {
        match ch {
            '\n' => {
                tokens.push(Token {
                    text: String::new(),
                    line,
                    kind: TokenKind::EndLine,
                });
                line += 1;
            }
            '\r' | ' ' | '\t' => {}
            '#' => {
                for (_, c) in chars.by_ref() {
                    if c == '\n' {
                        tokens.push(Token {
                            text: String::new(),
                            line,
                            kind: TokenKind::EndLine,
                        });
                        line += 1;
                        break;
                    }
                }
            }
            '/' if chars.peek().is_some_and(|(_, c)| *c == '*') => {
                chars.next();
                let mut closed = false;
                let mut previous_star = false;
                for (_, c) in chars.by_ref() {
                    if c == '\n' {
                        line += 1;
                    }
                    if previous_star && c == '/' {
                        closed = true;
                        break;
                    }
                    previous_star = c == '*';
                }
                if !closed {
                    return Err(BlockError {
                        line,
                        message: "unterminated comment".to_owned(),
                    });
                }
            }
            '{' => tokens.push(Token {
                text: ch.to_string(),
                line,
                kind: TokenKind::Open,
            }),
            '}' => tokens.push(Token {
                text: ch.to_string(),
                line,
                kind: TokenKind::Close,
            }),
            '[' => tokens.push(Token {
                text: ch.to_string(),
                line,
                kind: TokenKind::ListOpen,
            }),
            ']' => tokens.push(Token {
                text: ch.to_string(),
                line,
                kind: TokenKind::ListClose,
            }),
            ';' => tokens.push(Token {
                text: ch.to_string(),
                line,
                kind: TokenKind::Separator,
            }),
            '"' => {
                let start_line = line;
                let mut value = String::new();
                let mut closed = false;
                for (_, c) in chars.by_ref() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    if c == '\n' {
                        line += 1;
                    }
                    value.push(c);
                }
                if !closed {
                    return Err(BlockError {
                        line: start_line,
                        message: "unterminated quoted string".to_owned(),
                    });
                }
                tokens.push(Token {
                    text: value,
                    line: start_line,
                    kind: TokenKind::Word,
                });
            }
            _ => {
                let mut value = String::from(ch);
                while let Some((_, c)) = chars.peek().copied() {
                    if c.is_whitespace()
                        || matches!(c, '{' | '}' | '[' | ']' | ';' | '#')
                        || (c == '/' && chars.clone().nth(1).is_some_and(|(_, n)| n == '*'))
                    {
                        break;
                    }
                    chars.next();
                    value.push(c);
                }
                tokens.push(Token {
                    text: value,
                    line,
                    kind: TokenKind::Word,
                });
            }
        }
    }
    tokens.push(Token {
        text: String::new(),
        line,
        kind: TokenKind::EndLine,
    });
    Ok(tokens)
}

/// Parses blocks into leaf/container paths. Values are retained as CLI words, without shell escapes.
pub fn parse(input: &str) -> Result<Vec<Statement>, BlockError> {
    if input.len() > MAX_BLOCK_BYTES {
        return Err(BlockError {
            line: 1,
            message: "configuration block exceeds 1 MiB".to_owned(),
        });
    }
    let expanded = expand_indented(input);
    let input = expanded.as_deref().unwrap_or(input);
    let tokens = tokenize(input)?;
    let mut brackets = Vec::new();
    for token in &tokens {
        match token.kind {
            TokenKind::ListOpen => brackets.push(token.line),
            TokenKind::ListClose if brackets.pop().is_none() => {
                return Err(BlockError {
                    line: token.line,
                    message: "unexpected closing bracket".to_owned(),
                });
            }
            _ => {}
        }
    }
    if let Some(line) = brackets.last() {
        return Err(BlockError {
            line: *line,
            message: "unclosed leaf-list bracket".to_owned(),
        });
    }
    if tokens
        .windows(2)
        .any(|pair| pair[0].kind == TokenKind::ListOpen && pair[1].kind == TokenKind::ListClose)
    {
        return Err(BlockError {
            line: tokens
                .iter()
                .find(|token| token.kind == TokenKind::ListOpen)
                .map_or(1, |token| token.line),
            message: "leaf-list must contain at least one value".to_owned(),
        });
    }
    let mut statements = Vec::new();
    let mut stack: Vec<Vec<String>> = Vec::new();
    let mut pending: Vec<Token> = Vec::new();
    let mut line = 1usize;
    let mut last_open: Option<usize> = None;

    let flush =
        |pending: &mut Vec<Token>, stack: &[Vec<String>], statements: &mut Vec<Statement>| {
            if pending.is_empty() {
                return;
            }
            let all_tokens = std::mem::take(pending);
            let split_assignments = all_tokens.len() > 2
                && !all_tokens
                    .iter()
                    .any(|token| matches!(token.text.as_str(), "[" | "]"));
            let groups = if split_assignments {
                all_tokens
                    .chunks(2)
                    .map(<[Token]>::to_vec)
                    .collect::<Vec<_>>()
            } else {
                vec![all_tokens]
            };
            for tokens in groups {
                let statement_line = tokens[0].line;
                let list_start = tokens.iter().position(|token| token.text == "[");
                let leaf_list_values = list_start.map(|start| {
                    tokens[start + 1..]
                        .iter()
                        .take_while(|token| token.text != "]")
                        .map(|token| token.text.clone())
                        .collect::<Vec<_>>()
                });
                let mut words = tokens
                    .iter()
                    .map(|t| {
                        if t.text == "[" || t.text == "]" {
                            t.text.clone()
                        } else if t.text.chars().any(char::is_whitespace) {
                            format!("\"{}\"", t.text)
                        } else {
                            t.text.clone()
                        }
                    })
                    .collect::<Vec<_>>();
                if words.is_empty() {
                    return;
                }
                let name = words.remove(0);
                let mut path = stack.iter().flatten().cloned().collect::<Vec<_>>();
                path.push(name);
                statements.push(Statement {
                    path,
                    value: (!words.is_empty()).then(|| words.join(" ")),
                    leaf_list_values,
                    line: statement_line,
                    empty_block: false,
                });
            }
        };

    let mut i = 0;
    while i < tokens.len() {
        let token = &tokens[i];
        line = token.line;
        match token.kind {
            TokenKind::Word => pending.push(Token {
                text: token.text.clone(),
                line: token.line,
                kind: token.kind,
            }),
            TokenKind::ListOpen => pending.push(Token {
                text: "[".to_owned(),
                line,
                kind: TokenKind::Word,
            }),
            TokenKind::ListClose => {
                pending.push(Token {
                    text: "]".to_owned(),
                    line,
                    kind: TokenKind::Word,
                });
                flush(&mut pending, &stack, &mut statements);
            }
            TokenKind::Open => {
                let names = pending.drain(..).map(|t| t.text).collect::<Vec<_>>();
                if names.is_empty() {
                    return Err(BlockError {
                        line,
                        message: "opening brace needs a node name".to_owned(),
                    });
                }
                let mut path = stack.iter().flatten().cloned().collect::<Vec<_>>();
                path.extend(names.iter().cloned());
                let next_is_close = tokens
                    .get(i + 1)
                    .is_some_and(|t| t.kind == TokenKind::Close);
                statements.push(Statement {
                    path,
                    value: None,
                    leaf_list_values: None,
                    line,
                    empty_block: next_is_close,
                });
                if next_is_close {
                    last_open = Some(line);
                    i += 1;
                } else {
                    if stack.len() >= MAX_BLOCK_DEPTH {
                        return Err(BlockError {
                            line,
                            message: "configuration block nesting limit exceeded".to_owned(),
                        });
                    }
                    stack.push(names);
                    last_open = Some(line);
                }
            }
            TokenKind::Close => {
                flush(&mut pending, &stack, &mut statements);
                if stack.pop().is_none() {
                    return Err(BlockError {
                        line,
                        message: "unexpected closing brace".to_owned(),
                    });
                }
                last_open = None;
            }
            TokenKind::Separator => {
                flush(&mut pending, &stack, &mut statements);
            }
            TokenKind::EndLine => flush(&mut pending, &stack, &mut statements),
        }
        if statements.len() > MAX_BLOCK_STATEMENTS {
            return Err(BlockError {
                line,
                message: "configuration block statement limit exceeded".to_owned(),
            });
        }
        i += 1;
    }
    if !pending.is_empty() {
        flush(&mut pending, &stack, &mut statements);
    }
    if !stack.is_empty() {
        return Err(BlockError {
            line: last_open.unwrap_or(line),
            message: "unclosed brace".to_owned(),
        });
    }
    Ok(statements)
}

/// Converts the indented style-C output into the brace syntax used by the regular parser.
/// Indentation opens a block, and `!` closes the current list block.
fn expand_indented(input: &str) -> Option<String> {
    if input.contains('{') || input.contains('}') {
        return None;
    }
    let lines = input.lines().collect::<Vec<_>>();
    let distinct_indents = {
        let mut first_indent: Option<usize> = None;
        lines.iter().any(|line| {
            if line.trim().is_empty() {
                return false;
            }
            let indent = line.len() - line.trim_start_matches(' ').len();
            match first_indent {
                None => {
                    first_indent = Some(indent);
                    false
                }
                Some(first) => indent != first,
            }
        })
    };
    let style_c = distinct_indents
        || lines
            .iter()
            .any(|line| line.trim() == "!" || line.trim().starts_with("devices device "));
    if !style_c {
        return None;
    }

    let mut output = String::new();
    let mut blocks = Vec::<usize>::new();
    let meaningful = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim();
            (!trimmed.is_empty()
                && !(index == 0
                    && trimmed.starts_with("devices device ")
                    && trimmed.ends_with(" config")))
            .then_some(*line)
        })
        .collect::<Vec<_>>();

    for (position, line) in meaningful.iter().enumerate() {
        let indentation = line.len() - line.trim_start_matches(' ').len();
        let statement = line.trim();
        if statement == "!" {
            while blocks.last().is_some_and(|level| *level >= indentation) {
                blocks.pop();
                output.push_str("}\n");
            }
            continue;
        }
        while blocks.last().is_some_and(|level| *level >= indentation) {
            blocks.pop();
            output.push_str("}\n");
        }
        let next = meaningful.get(position + 1).copied();
        let opens = next.is_some_and(|next| {
            let next_indent = next.len() - next.trim_start_matches(' ').len();
            next.trim() == "!" && next_indent == indentation || next_indent > indentation
        });
        if opens {
            output.push_str(statement);
            output.push_str(" {\n");
            blocks.push(indentation);
        } else {
            if let Some((leaf, rest)) = statement.split_once(char::is_whitespace) {
                let value = rest.trim();
                if value.chars().any(char::is_whitespace)
                    && !value.starts_with('[')
                    && !value.starts_with('"')
                    && !value.contains('"')
                {
                    output.push_str(leaf);
                    output.push_str(" \"");
                    output.push_str(value);
                    output.push_str("\"\n");
                } else {
                    output.push_str(statement);
                    output.push('\n');
                }
            } else {
                output.push_str(statement);
                output.push('\n');
            }
        }
    }
    while blocks.pop().is_some() {
        output.push_str("}\n");
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::{MAX_BLOCK_BYTES, MAX_BLOCK_STATEMENTS, Statement, parse};

    #[test]
    fn parses_nested_blocks_lists_comments_and_literal_backslash() {
        let parsed = parse(
            r#"configure {
 card 1 {
 mda 1 { mda-type me6 }
 }
 names [a "two words"]
 primary-location "cf3:\"
 # ignored
 /* also ignored */
}
"#,
        )
        .expect("valid block");
        assert!(parsed.contains(&Statement {
            path: vec![
                "configure".into(),
                "card".into(),
                "1".into(),
                "mda".into(),
                "1".into(),
                "mda-type".into()
            ],
            value: Some("me6".into()),
            line: 3,
            empty_block: false,
            leaf_list_values: None,
        }));
        assert!(
            parsed
                .iter()
                .any(|s| s.path.last().is_some_and(|n| n == "names")
                    && s.value.as_deref() == Some("[ a \"two words\" ]")
                    && s.leaf_list_values.as_deref()
                        == Some(["a".to_owned(), "two words".to_owned()].as_slice()))
        );
        assert!(parsed.iter().any(|s| s.value.as_deref() == Some("cf3:\\")));
    }

    #[test]
    fn reports_unbalanced_braces_with_line_number() {
        let error = parse("configure {\n x {\n").expect_err("unclosed block");
        assert_eq!(error.line, 2);
        assert!(error.message.contains("unclosed"));
    }

    #[test]
    fn parses_indented_style_c_lists_and_relative_children() {
        let parsed = parse(
            "devices device r1 config\n configure card 1\n  card-type iom-1\n  mda 1\n   mda-type me6\n  !\n !\n",
        )
        .expect("style-C output can be pasted");
        assert!(parsed.iter().any(|statement| {
            statement.path == ["configure", "card", "1", "card-type"]
                && statement.value.as_deref() == Some("iom-1")
        }));
        assert!(parsed.iter().any(|statement| {
            statement.path == ["configure", "card", "1", "mda", "1", "mda-type"]
                && statement.value.as_deref() == Some("me6")
        }));
    }

    #[test]
    fn parses_multiple_statements_and_empty_blocks_on_one_line() {
        let parsed = parse("top { name edge; port 1/1 { mtu 9000; connector {} } }")
            .expect("valid inline block");
        assert!(
            parsed
                .iter()
                .any(|s| s.path == ["top", "name"] && s.value.as_deref() == Some("edge"))
        );
        assert!(
            parsed
                .iter()
                .any(|s| s.path == ["top", "port", "1/1", "mtu"]
                    && s.value.as_deref() == Some("9000"))
        );
        assert!(
            parsed
                .iter()
                .any(|s| s.path == ["top", "port", "1/1", "connector"] && s.empty_block)
        );
    }

    #[test]
    fn parses_project_authored_md_cli_fixture() {
        let fixture = include_str!("../../tests/fixtures/nokia-md-cli-sample.cfg");
        let started = std::time::Instant::now();
        let parsed = parse(fixture).expect("the project-authored example is valid");
        let elapsed = started.elapsed();
        eprintln!("MD-CLI example parsing: {elapsed:?}");
        assert!(elapsed < std::time::Duration::from_secs(2));
        assert!(
            parsed.len() > 100,
            "the full sample produces configuration statements"
        );
        assert!(parsed.iter().any(|s| s.path.ends_with(&[
            "port".to_owned(),
            "1/1/c1".to_owned(),
            "admin-state".to_owned()
        ])));
    }

    #[test]
    fn parses_a_block_at_the_statement_limit() {
        let mut input = String::with_capacity(850_000);
        input.push_str("ex {\ntop {\n");
        for index in 0..49_998 {
            input.push_str("name value");
            input.push_str(&format!("{index:05}\n"));
        }
        input.push_str("}\n}\n");
        assert!(input.len() < MAX_BLOCK_BYTES);
        let started = std::time::Instant::now();
        let parsed = parse(&input).expect("a maximum-size statement batch is valid");
        let elapsed = started.elapsed();
        eprintln!(
            "50,000-statement block parsing: {elapsed:?} ({} bytes)",
            input.len()
        );
        assert_eq!(parsed.len(), MAX_BLOCK_STATEMENTS);
        assert!(elapsed < std::time::Duration::from_secs(2));
    }

    #[test]
    fn parses_indented_style_c_multi_key_lists_and_container_only_blocks() {
        let style_c = "ex\r\n top\r\n  interface xe 1/1/c1/1\r\n   mtu 9000\r\n  !\r\n  route ipv4 10.0.0.0/24 100\r\n   metric 42\r\n  !\r\n";
        let parsed = parse(style_c).expect("multi-key style-C block parses");
        assert!(parsed.iter().any(|s| {
            s.path == ["ex", "top", "interface", "xe", "1/1/c1/1", "mtu"]
                && s.value.as_deref() == Some("9000")
        }));
        assert!(parsed.iter().any(|s| {
            s.path == ["ex", "top", "route", "ipv4", "10.0.0.0/24", "100", "metric"]
                && s.value.as_deref() == Some("42")
        }));

        let without_lists = "ex\n top\n  name router-1\n";
        let parsed_plain = parse(without_lists).expect("container-only indented block parses");
        assert!(parsed_plain.iter().any(|s| {
            s.path == ["ex", "top", "name"] && s.value.as_deref() == Some("router-1")
        }));
    }
}
