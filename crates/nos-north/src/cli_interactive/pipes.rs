//! Bounded regular-expression filtering (`| match`), line-oriented configuration comparison
//! (`| compare`), and session-persistent output pagination (`terminal length <0..512>`).

use std::collections::VecDeque;

use regex::{Regex, RegexBuilder};

use super::analysis::OutputFilter;

/// Maximum byte length of a `| match` regular expression.
pub const MAX_MATCH_PATTERN_BYTES: usize = 1024;

/// Compiled NFA size budget for [`RegexBuilder`] (256 KiB).
pub const REGEX_SIZE_LIMIT: usize = 256 * 1024;

/// Compiled lazy-DFA cache budget for [`RegexBuilder`] (256 KiB).
pub const REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;

/// Maximum allowed value for `terminal length <n>` (`0` disables pagination).
pub const MAX_TERMINAL_LENGTH: u16 = 512;

/// First page to display immediately and any queued `--More--` continuation pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaginatedOutput {
    /// Immediate output payload ending with `\r\n` (including `--More--\r\n` when truncated).
    pub first_page: String,
    /// Subsequent pages to emit on `Space` / `Enter`.
    pub remaining_pages: VecDeque<String>,
}

/// Compiles a bounded linear-time regular expression (immune to catastrophic backtracking ReDoS).
///
/// # Errors
///
/// Returns a human-readable error message when `pattern` is empty, exceeds
/// [`MAX_MATCH_PATTERN_BYTES`], has invalid syntax, or exceeds [`REGEX_SIZE_LIMIT`].
pub fn compile_bounded_regex(pattern: &str) -> Result<Regex, String> {
    if pattern.is_empty() {
        return Err("regular expression cannot be empty".to_owned());
    }
    if pattern.len() > MAX_MATCH_PATTERN_BYTES {
        return Err(format!(
            "regular expression exceeds maximum length of {MAX_MATCH_PATTERN_BYTES} bytes"
        ));
    }
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|err| format!("invalid regular expression: {err}"))
}

/// Applies the ordered chain of textual output filters (`include`, `include -c`, `exclude`,
/// `match`, `count`).
///
/// Note: `Compare` and `Display` are resolved upstream while reading the configuration trees;
/// `Pagination` and `WithoutPagination` are handled downstream by [`paginate_output`].
///
/// # Errors
///
/// Returns an error string if a `Match` pattern fails [`compile_bounded_regex`].
pub fn apply_text_filters(mut text: String, filters: &[OutputFilter]) -> Result<String, String> {
    for filter in filters {
        match filter {
            OutputFilter::Include(pattern) => {
                text = text
                    .lines()
                    .filter(|line| line.contains(pattern.as_str()))
                    .collect::<Vec<_>>()
                    .join("\r\n");
            }
            OutputFilter::IncludeContext(radius, pattern) => {
                let lines: Vec<&str> = text.lines().collect();
                let mut keep = vec![false; lines.len()];
                for (idx, line) in lines.iter().enumerate() {
                    if line.contains(pattern.as_str()) {
                        let start = idx.saturating_sub(*radius);
                        let end = idx
                            .saturating_add(*radius)
                            .min(lines.len().saturating_sub(1));
                        if !lines.is_empty() {
                            for slot in &mut keep[start..=end] {
                                *slot = true;
                            }
                        }
                    }
                }
                text = lines
                    .into_iter()
                    .zip(keep)
                    .filter_map(|(line, kept)| kept.then_some(line))
                    .collect::<Vec<_>>()
                    .join("\r\n");
            }
            OutputFilter::Exclude(pattern) => {
                text = text
                    .lines()
                    .filter(|line| !line.contains(pattern.as_str()))
                    .collect::<Vec<_>>()
                    .join("\r\n");
            }
            OutputFilter::Match(pattern) => {
                let regex = compile_bounded_regex(pattern)?;
                text = text
                    .lines()
                    .filter(|line| regex.is_match(line))
                    .collect::<Vec<_>>()
                    .join("\r\n");
            }
            OutputFilter::Tally => {
                text = text.lines().count().to_string();
            }
            OutputFilter::Head(limit) => {
                text = text.lines().take(*limit).collect::<Vec<_>>().join("\r\n");
            }
            OutputFilter::Tail(limit) => {
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(*limit);
                text = lines[start..].join("\r\n");
            }
            OutputFilter::Begin(pattern) => {
                let lines: Vec<&str> = text.lines().collect();
                if let Some(pos) = lines
                    .iter()
                    .position(|line| line.contains(pattern.as_str()))
                {
                    text = lines[pos..].join("\r\n");
                } else {
                    text.clear();
                }
            }
            OutputFilter::Until(pattern) => {
                let lines: Vec<&str> = text.lines().collect();
                if let Some(pos) = lines
                    .iter()
                    .position(|line| line.contains(pattern.as_str()))
                {
                    text = lines[..=pos].join("\r\n");
                } else {
                    text = lines.join("\r\n");
                }
            }
            OutputFilter::Linnum => {
                text = text
                    .lines()
                    .enumerate()
                    .map(|(idx, line)| format!("{}: {line}", idx + 1))
                    .collect::<Vec<_>>()
                    .join("\r\n");
            }
            OutputFilter::WithoutPagination
            | OutputFilter::Pagination
            | OutputFilter::Display(_)
            | OutputFilter::Tabular
            | OutputFilter::Select(_)
            | OutputFilter::Deselect(_)
            | OutputFilter::Compare(_) => {}
        }
    }
    Ok(text)
}

fn normalized_diff_lines(input: &str) -> Vec<(usize, &str)> {
    input
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && t != "!"
        })
        .map(|l| {
            let indent = l.len().saturating_sub(l.trim_start_matches(' ').len());
            (indent, l)
        })
        .collect()
}

/// Renders a readable `+/-` line diff with minimal hierarchical ancestor context between `before`
/// (reference configuration, e.g. `running` or `rollback <n>`) and `after` (inspected configuration).
pub fn render_compare_diff(before: &str, after: &str) -> String {
    let before_lines = normalized_diff_lines(before);
    let after_lines = normalized_diff_lines(after);
    if before_lines == after_lines {
        return String::new();
    }

    let m = before_lines.len();
    let n = after_lines.len();
    let mut dp = vec![vec![0usize; n.saturating_add(1)]; m.saturating_add(1)];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if before_lines[i] == after_lines[j] {
                dp[i + 1][j + 1].saturating_add(1)
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DiffOp {
        Keep,
        Delete,
        Insert,
    }

    let mut ops: Vec<(DiffOp, usize, &str)> = Vec::with_capacity(m.saturating_add(n));
    let mut walk = (0..m.saturating_add(n)).scan((0usize, 0usize), |(i, j), _| {
        if *i < m && *j < n && before_lines[*i] == after_lines[*j] {
            let item = (DiffOp::Keep, before_lines[*i].0, before_lines[*i].1);
            *i += 1;
            *j += 1;
            Some(item)
        } else if *i < m && (*j == n || dp[*i + 1][*j] >= dp[*i][*j + 1]) {
            let item = (DiffOp::Delete, before_lines[*i].0, before_lines[*i].1);
            *i += 1;
            Some(item)
        } else if *j < n {
            let item = (DiffOp::Insert, after_lines[*j].0, after_lines[*j].1);
            *j += 1;
            Some(item)
        } else {
            None
        }
    });
    ops.extend(&mut walk);

    let mut ancestors: Vec<(usize, &str, bool)> = Vec::new();
    let mut out = Vec::new();
    for (op, indent, line) in ops {
        match op {
            DiffOp::Keep => {
                // Top-level `devices device <id> config` header has indent 0 while its children
                // have indent >= 1; pop any ancestor with indent >= current (except keeping a
                // `devices device ...` header at indent 0 for indent >= 1 children).
                ancestors.retain(|(anc_indent, _, _)| *anc_indent < indent);
                ancestors.push((indent, line, false));
            }
            DiffOp::Delete | DiffOp::Insert => {
                ancestors.retain(|(anc_indent, _, _)| *anc_indent < indent);
                for (_, anc_line, emitted) in &mut ancestors {
                    if !*emitted {
                        out.push(format!("  {anc_line}"));
                        *emitted = true;
                    }
                }
                let marker = if op == DiffOp::Delete { '-' } else { '+' };
                out.push(format!("{marker} {line}"));
            }
        }
    }
    out.join("\r\n")
}

/// Splits `text` according to `configured_length` (`Some(0)` = pagination disabled across PTY
/// resizes), falling back to `terminal_lines`, with per-command `| more` / `| nomore` overrides.
pub fn paginate_output(
    text: String,
    terminal_lines: u16,
    configured_length: Option<u16>,
    filters: &[OutputFilter],
) -> PaginatedOutput {
    let mut command_override: Option<bool> = None;
    for filter in filters {
        match filter {
            OutputFilter::WithoutPagination => command_override = Some(false),
            OutputFilter::Pagination => command_override = Some(true),
            _ => {}
        }
    }

    let base_length = configured_length.unwrap_or(terminal_lines);
    let effective_lines: usize = match command_override {
        Some(false) => 0,
        Some(true) => {
            if base_length > 0 {
                usize::from(base_length)
            } else if terminal_lines > 0 {
                usize::from(terminal_lines)
            } else {
                24
            }
        }
        None => usize::from(base_length),
    };

    if effective_lines == 0 {
        return PaginatedOutput {
            first_page: format!("{text}\r\n"),
            remaining_pages: VecDeque::new(),
        };
    }

    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    if lines.len() <= effective_lines {
        return PaginatedOutput {
            first_page: format!("{text}\r\n"),
            remaining_pages: VecDeque::new(),
        };
    }

    let tail = lines.split_off(effective_lines);
    let remaining_pages: VecDeque<String> = tail
        .chunks(effective_lines)
        .map(|chunk| format!("{}\r\n", chunk.join("\r\n")))
        .collect();
    let first_page = format!("{}\r\n--More--\r\n", lines.join("\r\n"));
    PaginatedOutput {
        first_page,
        remaining_pages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_interactive::analysis::CompareTarget;

    #[test]
    fn bounded_regex_enforces_exact_byte_and_compile_limits() {
        assert!(compile_bounded_regex("").is_err());
        assert!(compile_bounded_regex("[unclosed").is_err());

        // Boundary 1024 vs 1025 bytes.
        let ok_1024 = "a".repeat(MAX_MATCH_PATTERN_BYTES);
        assert!(compile_bounded_regex(&ok_1024).is_ok());
        let too_long_1025 = "a".repeat(MAX_MATCH_PATTERN_BYTES + 1);
        assert!(compile_bounded_regex(&too_long_1025).is_err());

        // Huge repetition blowing NFA size limit (256 KiB) is rejected quickly.
        let start = std::time::Instant::now();
        assert!(compile_bounded_regex("(a{200}){200}").is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(200));

        // Valid alternation and anchors match accurately.
        let re = compile_bounded_regex(r"mtu (1500|9000)$").expect("valid regex");
        assert!(re.is_match("  mtu 9000"));
        assert!(!re.is_match("  mtu 1400"));
    }

    #[test]
    fn apply_text_filters_chains_match_exclude_include_context_and_tally() {
        let sample = "interfaces\r\n interface eth0\r\n  mtu 1500\r\n interface eth1\r\n  mtu 9000\r\n  descr core".to_owned();
        let filtered = apply_text_filters(
            sample.clone(),
            &[
                OutputFilter::Match(r"mtu (1500|9000)".to_owned()),
                OutputFilter::Exclude("1500".to_owned()),
            ],
        )
        .expect("valid filter chain");
        assert_eq!(filtered, "  mtu 9000");

        let counted = apply_text_filters(
            sample.clone(),
            &[
                OutputFilter::Match(r"interface eth[0-9]+".to_owned()),
                OutputFilter::Tally,
            ],
        )
        .expect("count chain");
        assert_eq!(counted, "2");

        let with_ctx = apply_text_filters(
            sample,
            &[OutputFilter::IncludeContext(1, "mtu 9000".to_owned())],
        )
        .expect("context");
        assert_eq!(with_ctx, " interface eth1\r\n  mtu 9000\r\n  descr core");
    }

    #[test]
    fn render_compare_diff_preserves_headers_and_omits_unchanged_siblings() {
        let before = "devices device r1 config\r\n interfaces\r\n  interface eth0\r\n   mtu 1500\r\n  !\r\n  interface eth1\r\n   mtu 1500\r\n  !";
        let after = "devices device r1 config\r\n interfaces\r\n  interface eth0\r\n   mtu 1500\r\n  !\r\n  interface eth1\r\n   mtu 9000\r\n   descr backbone\r\n  !";

        assert_eq!(render_compare_diff(before, before), "");
        let diff = render_compare_diff(before, after);
        assert!(diff.contains("  devices device r1 config"), "{diff}");
        assert!(diff.contains("   interfaces"), "{diff}");
        assert!(diff.contains("    interface eth1"), "{diff}");
        assert!(diff.contains("-    mtu 1500"), "{diff}");
        assert!(diff.contains("+    mtu 9000"), "{diff}");
        assert!(diff.contains("+    descr backbone"), "{diff}");
        assert!(!diff.contains("eth0"), "unchanged eth0 omitted: {diff}");
    }

    #[test]
    fn paginate_output_respects_terminal_length_zero_and_per_command_overrides() {
        let body = (1..=25)
            .map(|i| format!("line-{i}"))
            .collect::<Vec<_>>()
            .join("\r\n");

        // Default terminal_lines = 10 -> paginated into 10 + 10 + 5.
        let p = paginate_output(body.clone(), 10, None, &[]);
        assert!(p.first_page.ends_with("--More--\r\n"));
        assert_eq!(p.remaining_pages.len(), 2);

        // Exact boundary: 25 lines with configured_length = Some(25) -> single page, no --More--.
        let exact = paginate_output(body.clone(), 10, Some(25), &[]);
        assert!(!exact.first_page.contains("--More--"));
        assert!(exact.remaining_pages.is_empty());

        // Boundary 24 -> 2 pages.
        let one_over = paginate_output(body.clone(), 10, Some(24), &[]);
        assert!(one_over.first_page.contains("--More--"));
        assert_eq!(one_over.remaining_pages.len(), 1);

        // `terminal length 0` survives PTY resize (`terminal_lines = 24`) without `--More--`.
        let disabled = paginate_output(body.clone(), 24, Some(0), &[]);
        assert!(!disabled.first_page.contains("--More--"));
        assert!(disabled.remaining_pages.is_empty());

        // Explicit `| more` overrides `terminal length 0`.
        let forced_more = paginate_output(body.clone(), 10, Some(0), &[OutputFilter::Pagination]);
        assert!(forced_more.first_page.contains("--More--"));
        assert_eq!(forced_more.remaining_pages.len(), 2);

        // Explicit `| nomore` overrides `terminal length 5`.
        let forced_nomore = paginate_output(
            body,
            24,
            Some(5),
            &[
                OutputFilter::Compare(CompareTarget::Running),
                OutputFilter::WithoutPagination,
            ],
        );
        assert!(!forced_nomore.first_page.contains("--More--"));
        assert!(forced_nomore.remaining_pages.is_empty());
    }

    #[test]
    fn head_tail_begin_until_and_linnum_filters_chain_cleanly() {
        let sample = "alpha\nbeta\ngamma\ndelta\nepsilon".to_owned();

        let head = apply_text_filters(sample.clone(), &[OutputFilter::Head(2)]).expect("head");
        assert_eq!(head, "alpha\r\nbeta");

        let tail = apply_text_filters(sample.clone(), &[OutputFilter::Tail(2)]).expect("tail");
        assert_eq!(tail, "delta\r\nepsilon");

        let begin = apply_text_filters(sample.clone(), &[OutputFilter::Begin("gamma".to_owned())])
            .expect("begin");
        assert_eq!(begin, "gamma\r\ndelta\r\nepsilon");

        let begin_miss =
            apply_text_filters(sample.clone(), &[OutputFilter::Begin("missing".to_owned())])
                .expect("begin miss");
        assert_eq!(begin_miss, "");

        let until = apply_text_filters(sample.clone(), &[OutputFilter::Until("gamma".to_owned())])
            .expect("until");
        assert_eq!(until, "alpha\r\nbeta\r\ngamma");

        let until_miss =
            apply_text_filters(sample.clone(), &[OutputFilter::Until("missing".to_owned())])
                .expect("until miss");
        assert_eq!(until_miss, "alpha\r\nbeta\r\ngamma\r\ndelta\r\nepsilon");

        let chained = apply_text_filters(
            sample,
            &[
                OutputFilter::Begin("beta".to_owned()),
                OutputFilter::Until("delta".to_owned()),
                OutputFilter::Linnum,
            ],
        )
        .expect("chained");
        assert_eq!(chained, "1: beta\r\n2: gamma\r\n3: delta");
    }
}
