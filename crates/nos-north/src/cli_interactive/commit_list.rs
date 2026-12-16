//! `show commit list [<n>]`: the commits of the store, newest first, with their number, date, author,
//! comment and label (the command that NSO operators expect; `show configuration commit list` is
//! accepted too).
//!
//! The list is read from the history of the store (`Core::history_log`), not from the history of the
//! CLI session. The comment and the label of a commit made by the CLI are kept in its message
//! (`cli commit comment <comment> label <label>`, see `NorthCommitOptions`); other commits
//! (NETCONF, queue, services) show their message as the comment and have no label.

use nos_store::history_log::CommitSummary;

/// Number of commits listed when the line gives none.
pub const COUNT_DEFAULT: usize = 20;
/// Largest number of commits listed.
pub const COUNT_MAX: usize = 1000;

const COMMENT_MARK: &str = " comment ";
const COMMENT_MARK_FR: &str = " commentaire ";
const LABEL_MARK: &str = " label ";
const LABEL_MARK_FR: &str = " etiquette ";

/// Recognizes a `show commit list [<n>]` line (words compared without case, already lowered).
///
/// `None`: not this command. `Some(Err(text))`: this command with a bad argument.
///
/// ```
/// use nos_north::cli_interactive::commit_list::parse;
///
/// assert_eq!(parse("show commit list"), Some(Ok(20)));
/// assert_eq!(parse("show configuration commit list 5"), Some(Ok(5)));
/// assert!(matches!(parse("show commit list x"), Some(Err(_))));
/// assert_eq!(parse("show history"), None);
/// ```
pub fn parse(lower: &str) -> Option<Result<usize, String>> {
    let words: Vec<&str> = lower.split_whitespace().collect();
    let rest = match words.as_slice() {
        ["show", "commit", "list", rest @ ..]
        | ["show", "configuration", "commit", "list", rest @ ..] => rest,
        _ => return None,
    };
    Some(match rest {
        [] => Ok(COUNT_DEFAULT),
        [count] => match count.parse::<usize>() {
            Ok(n) if n >= 1 => Ok(n.min(COUNT_MAX)),
            _ => Err("usage: show commit list [<number of commits ≥ 1>]".to_owned()),
        },
        _ => Err("usage: show commit list [<number of commits ≥ 1>]".to_owned()),
    })
}

/// Splits the message of a commit into its comment and its label.
///
/// A message without comment gives the message itself as comment (`cli commit`, `lsa queue: ...`).
///
/// ```
/// use nos_north::cli_interactive::commit_list::split_message;
///
/// assert_eq!(
///     split_message("cli commit comment add vlan label ticket-42"),
///     ("add vlan".to_owned(), "ticket-42".to_owned())
/// );
/// assert_eq!(split_message("cli commit"), ("cli commit".to_owned(), String::new()));
/// ```
pub fn split_message(message: &str) -> (String, String) {
    let body = message
        .split("\n\ntransaction ")
        .next()
        .unwrap_or(message)
        .trim_end();
    fn split_label(body: &str) -> (&str, &str) {
        for mark in [LABEL_MARK, LABEL_MARK_FR] {
            if let Some(at) = body.rfind(mark) {
                let candidate = &body[at + mark.len()..];
                if !candidate.is_empty() && !candidate.contains(char::is_whitespace) {
                    return (&body[..at], candidate);
                }
            }
        }
        (body, "")
    }
    let (rest, label) = split_label(body);
    let comment = rest
        .find(COMMENT_MARK)
        .map(|at| &rest[at + COMMENT_MARK.len()..])
        .or_else(|| {
            rest.find(COMMENT_MARK_FR)
                .map(|at| &rest[at + COMMENT_MARK_FR.len()..])
        })
        .unwrap_or(rest);
    (comment.to_owned(), label.to_owned())
}

/// Keeps only user-facing commits, discarding internal transaction markers and per-device sub-commits.
pub fn filter_user_commits(log: Vec<CommitSummary>) -> Vec<CommitSummary> {
    log.into_iter()
        .filter(|c| {
            !crate::commands::is_commit_marker(&c.message)
                && nos_txn::transaction::parse_device_message(&c.message).is_none()
        })
        .collect()
}

/// `YYYY-MM-DD HH:MM:SS` (UTC) of a time in milliseconds since the Unix epoch.
///
/// ```
/// use nos_north::cli_interactive::commit_list::format_time;
///
/// assert_eq!(format_time(0), "1970-01-01 00:00:00");
/// assert_eq!(format_time(1_700_000_000_000), "2023-11-14 22:13:20");
/// ```
pub fn format_time(millis: u64) -> String {
    let seconds = millis / 1000;
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    // Days since 1970-01-01 to a civil date (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = if month_part < 10 {
        month_part + 3
    } else {
        month_part - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let second_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        second_of_day / 3600,
        (second_of_day % 3600) / 60,
        second_of_day % 60
    )
}

/// Control characters of free text (comment, label, author) must not reach the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The table of `commits` (newest first, as the store gives them), lines ended by CR LF.
///
/// ```
/// use nos_north::cli_interactive::commit_list::render;
///
/// assert!(render(&[]).contains("No commit"));
/// ```
pub fn render(commits: &[CommitSummary]) -> String {
    if commits.is_empty() {
        return "No commit.\r\n".to_owned();
    }
    let rows: Vec<[String; 6]> = commits
        .iter()
        .enumerate()
        .map(|(index, commit)| {
            let (comment, label) = split_message(&commit.message);
            [
                commit.number_value.0.to_string(),
                index.to_string(),
                format_time(commit.timestamp.0),
                printable(&commit.author),
                printable(&label),
                printable(&comment),
            ]
        })
        .collect();
    let titles = [
        "Number",
        "Index",
        "Date (UTC)",
        "Author",
        "Label",
        "Comment",
    ];
    let mut widths = titles.map(|t| t.chars().count());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &[String; 6]| {
        let mut out = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index + 1 == cells.len() {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{cell:<width$}  ", width = widths[index]));
            }
        }
        out.push_str("\r\n");
        out
    };
    let mut out = line(&titles.map(str::to_owned));
    for row in &rows {
        out.push_str(&line(row));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
    use nos_txn::errors::EffectOnDevice;
    use nos_txn::plan::PlanFingerprint;
    use nos_txn::tracked::{IdTransaction, commit_message, start_message};
    use nos_txn::transaction::device_failure_message;

    #[test]
    fn split_message_handles_english_french_and_transaction_footer() {
        let tx = IdTransaction::from_value(42);
        let stored = commit_message("cli commit comment add vlan label ticket-42", tx);
        assert_eq!(
            split_message(&stored),
            ("add vlan".to_owned(), "ticket-42".to_owned())
        );
        let plain = commit_message("cli commit", tx);
        assert_eq!(
            split_message(&plain),
            ("cli commit".to_owned(), String::new())
        );
        assert_eq!(
            split_message("cli commit commentaire add vlan etiquette ticket-42"),
            ("add vlan".to_owned(), "ticket-42".to_owned())
        );
        assert_eq!(
            split_message("cli commit comment fix label on uplink"),
            ("fix label on uplink".to_owned(), String::new())
        );

        let rendered = render(&[CommitSummary {
            number_value: CommitNumber(3),
            author: "admin".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            message: stored,
            devices: Vec::new(),
        }]);
        assert!(
            !rendered.contains("??"),
            "no control artifacts: {rendered:?}"
        );
        assert!(
            rendered.starts_with("Number  Index"),
            "Number and Index columns should lead the table: {rendered:?}"
        );
        assert!(rendered.contains("3       0"), "{rendered:?}");
        assert!(rendered.contains("ticket-42"), "{rendered:?}");
        assert!(rendered.contains("add vlan"), "{rendered:?}");
    }

    #[test]
    fn filter_user_commits_strips_markers_and_device_subcommits() {
        let tx = IdTransaction::from_value(7);
        let dev = DeviceId::new("r1").expect("device id");
        let fp = PlanFingerprint::from_bytes([0xab; 32]);
        let log = vec![
            CommitSummary {
                number_value: CommitNumber(4),
                author: "nos-txn".to_owned(),
                timestamp: Timestamp(4000),
                message: start_message(tx, &dev, &fp),
                devices: Vec::new(),
            },
            CommitSummary {
                number_value: CommitNumber(3),
                author: "admin".to_owned(),
                timestamp: Timestamp(3000),
                message: commit_message("cli commit comment second label v2", tx),
                devices: vec![dev.clone()],
            },
            CommitSummary {
                number_value: CommitNumber(2),
                author: "nos-txn".to_owned(),
                timestamp: Timestamp(2000),
                message: device_failure_message(tx, &dev, EffectOnDevice::Unchanged),
                devices: vec![dev.clone()],
            },
            CommitSummary {
                number_value: CommitNumber(1),
                author: "admin".to_owned(),
                timestamp: Timestamp(1000),
                message: commit_message("cli commit comment first label v1", tx),
                devices: vec![dev],
            },
        ];
        let filtered = filter_user_commits(log);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].number_value, CommitNumber(3));
        assert_eq!(filtered[1].number_value, CommitNumber(1));
    }
}
