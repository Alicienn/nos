//! `show commit list [<n>]`: the commits of the store, newest first, with their number, date, author,
//! comment and label (the command that NSO operators expect; `show configuration commit list` is
//! accepted too).
//!
//! The list is read from the history of the store (`Core::history_log`), not from the history of the
//! CLI session. The comment and the label of a commit made by the CLI are kept in its message
//! (`cli commit commentaire <comment> etiquette <label>`, see `NorthCommitOptions`); other commits
//! (NETCONF, queue, services) show their message as the comment and have no label.

use nos_store::history_log::CommitSummary;

/// Number of commits listed when the line gives none.
pub const COUNT_DEFAULT: usize = 20;
/// Largest number of commits listed.
pub const COUNT_MAX: usize = 1000;

const COMMENT_MARK: &str = " commentaire ";
const LABEL_MARK: &str = " etiquette ";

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
            _ => Err("usage : show commit list [<nombre de commits ≥ 1>]".to_owned()),
        },
        _ => Err("usage : show commit list [<nombre de commits ≥ 1>]".to_owned()),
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
///     split_message("cli commit commentaire add vlan etiquette ticket-42"),
///     ("add vlan".to_owned(), "ticket-42".to_owned())
/// );
/// assert_eq!(split_message("cli commit"), ("cli commit".to_owned(), String::new()));
/// ```
pub fn split_message(message: &str) -> (String, String) {
    let (rest, label) = match message.rfind(LABEL_MARK) {
        Some(at) => (&message[..at], &message[at + LABEL_MARK.len()..]),
        None => (message, ""),
    };
    let comment = match rest.find(COMMENT_MARK) {
        Some(at) => &rest[at + COMMENT_MARK.len()..],
        None => rest,
    };
    (comment.to_owned(), label.to_owned())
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
/// assert!(render(&[]).contains("Aucun commit"));
/// ```
pub fn render(commits: &[CommitSummary]) -> String {
    if commits.is_empty() {
        return "Aucun commit.\r\n".to_owned();
    }
    let rows: Vec<[String; 5]> = commits
        .iter()
        .map(|commit| {
            let (comment, label) = split_message(&commit.message);
            [
                commit.number_value.0.to_string(),
                format_time(commit.timestamp.0),
                printable(&commit.author),
                printable(&label),
                printable(&comment),
            ]
        })
        .collect();
    let titles = ["Numero", "Date (UTC)", "Auteur", "Label", "Commentaire"];
    let mut widths = titles.map(|t| t.chars().count());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &[String; 5]| {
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
