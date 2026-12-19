//! Parsing of interactive CLI lines and completion from YANG (contract of WP402, J4).
//!
//! **C** style only (`NSO-CLI-STYLE-01`, close to Cisco XR): YANG node names are typed separated
//! by spaces; a list is followed by its keys; a leaf by its value. The J style is not
//! in J4. The functions are **pure** (no core, no network): [`parse_line`] and
//! [`complete_now`] are tested and fuzzed on their own. Body: WP418.
//!
//! # Grammar (proposed, to be validated)
//!
//! | Mode | Line | Meaning |
//! |---|---|---|
//! | operational | `show configuration [<path>] [\| include <t> \| exclude <t> \| count \| nomore]` | shows `running` |
//! | operational | `show configuration commit changes` | differences between `candidate` and `running` |
//! | operational | `show history [<n>]` | latest commits |
//! | operational | `configure` | enters configuration mode |
//! | configuration | `<path> <value>` | writes a leaf or creates an entry (in `candidate`) |
//! | configuration | `no <path>` | deletes |
//! | configuration | `show [<path>]` | shows `candidate` |
//! | configuration | `validate` | validates `candidate` |
//! | configuration | `commit [confirmed SECONDS] [comment TEXT] [label TEXT] [dry-run] [commit-queue async|sync SECONDS|bypass [error-option ...]]` | commits |
//! | configuration | `abort` | abandons changes (`discard-changes`) |
//! | configuration | `rollback configuration <n>` | prepares a rollback to version `n` |
//! | configuration | `top`, `up`, `exit`, `end` | navigation and mode exit |
//! | both | `?`, `help`, `exit`, `quit` | help, exit |
//!
//! ```no_run
//! use nos_north::cli_interactive::analysis::{parse_line, CliContext};
//!
//! # fn example(schema: &nos_yang::context::YangContext) {
//! let context = CliContext::new();
//! let command = parse_line("show configuration", &context, schema, None);
//! println!("{command:?}");
//! # }
//! ```

use nos_data::path::{DataPath, Predicate, Step};
use nos_store::engine::{CommitNumber, DeviceId};
use nos_yang::context::YangContext;
use nos_yang::schema::{NodeKind, NodeSchema, TypeKind};
use thiserror::Error;

use crate::tls::NorthboundTarget;

/// Session mode.
///
/// ```
/// use nos_north::cli_interactive::analysis::ModeCli;
///
/// assert_ne!(ModeCli::Operational, ModeCli::Configuration);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeCli {
    /// Operational mode (prompt `nos# `).
    Operational,
    /// Configuration mode (prompt `nos(config)# `), on `candidate`.
    Configuration,
}

/// Where the session stands: mode and position in the tree.
///
/// ```
/// use nos_north::cli_interactive::analysis::{CliContext, ModeCli};
///
/// assert_eq!(CliContext::new().mode, ModeCli::Operational);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliContext {
    /// Current mode.
    pub mode: ModeCli,
    /// Current position (`None`: root). Changes with list entries and containers.
    pub position: Option<NorthboundTarget>,
}

impl CliContext {
    /// New session: operational mode, at the root. Function written.
    ///
    /// ```
    /// use nos_north::cli_interactive::analysis::CliContext;
    ///
    /// assert!(CliContext::new().position.is_none());
    /// ```
    pub fn new() -> CliContext {
        CliContext {
            mode: ModeCli::Operational,
            position: None,
        }
    }
}

impl Default for CliContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Dry-run output format requested via `commit dry-run outformat <format>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunOutformat {
    /// C-style / curly-braces CLI diff (`outformat cli`).
    Cli,
    /// Native device payload (`outformat native`).
    Native,
    /// NETCONF XML payload (`outformat xml`).
    Xml,
}

/// Comparison target for the `| compare` output filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareTarget {
    /// Compare against current `running` (`| compare` or `| compare running`).
    Running,
    /// Compare against the commit `n` steps back (`| compare rollback <n>`).
    Rollback(u64),
}

/// Output filter after a `|`.
///
/// ```
/// use nos_north::cli_interactive::analysis::OutputFilter;
///
/// assert_eq!(OutputFilter::Tally, OutputFilter::Tally);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputFilter {
    /// `include <text>`: keeps the lines that contain the text.
    Include(String),
    /// `exclude <text>`: removes these lines.
    Exclude(String),
    /// `count`: line count.
    Tally,
    /// `nomore`: no pagination.
    WithoutPagination,
    /// `more`: pagination enabled.
    Pagination,
    /// `display <format>`: output format.
    Display(String),
    /// `include -c <n> <text>`: context around the kept lines.
    IncludeContext(usize, String),
    /// `tab`: tabular format.
    Tabular,
    /// `select <expression>`.
    Select(String),
    /// `de-select <expression>`.
    Deselect(String),
    /// `match <regex>`: keeps lines matching a bounded linear-time regular expression.
    Match(String),
    /// `compare [running | rollback <n>]`: diffs configuration output against `running` or history.
    Compare(CompareTarget),
    /// `head <n>`: keeps the first `n` lines (1 to 100 000).
    Head(usize),
    /// `tail <n>`: keeps the last `n` lines (1 to 100 000).
    Tail(usize),
    /// `begin <text>`: drops lines until the first line containing `text`.
    Begin(String),
    /// `until <text>`: keeps lines up to and including the first line containing `text`.
    Until(String),
    /// `linnum`: prefixes each output line with its 1-based line number.
    Linnum,
}

/// What `show` displays.
///
/// ```
/// use nos_north::cli_interactive::analysis::SourceShow;
///
/// assert_ne!(SourceShow::Running, SourceShow::Differences);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceShow {
    /// `running`.
    Running,
    /// `candidate` (in configuration mode).
    Candidate,
    /// Differences between `candidate` and `running`.
    Differences,
    /// Commit history.
    History,
}

/// One command of the interactive CLI, parsed.
///
/// ```
/// use nos_north::cli_interactive::analysis::CliCommand;
///
/// assert_eq!(CliCommand::Empty, CliCommand::Empty);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Empty line: nothing.
    Empty,
    /// `show ...`.
    Show {
        /// What is displayed.
        source: SourceShow,
        /// Subtree; `None`: that of the current position.
        target: Option<NorthboundTarget>,
        /// All targets when a range is used in the path.
        multiple_targets: Vec<NorthboundTarget>,
        /// Requested number of entries (history).
        limit: Option<usize>,
        /// `|` filters.
        filters: Vec<OutputFilter>,
    },
    /// `configure`: enters shared configuration mode.
    Configure,
    /// `configure exclusive`: enters configuration mode with an exclusive candidate lock.
    ConfigureExclusive,
    /// `configure private`: enters configuration mode on a session-isolated private candidate.
    ConfigurePrivate,
    /// `rebase`: rebases the session's private candidate onto current `running`.
    Rebase,
    /// `terminal length <0..512>`: sets persistent session page height (`0` disables `--More--`).
    TerminalLength(u16),
    /// `commit dry-run [outformat cli|native|xml] ...` with structured format or output pipes.
    CommitDryRun {
        /// Requested preview format.
        outformat: DryRunOutformat,
        /// `confirmed [<seconds>]`.
        confirmed: Option<u32>,
        /// `comment <text>`.
        comment: Option<String>,
        /// `label <text>`.
        label: Option<String>,
        /// `commit-queue async|sync [seconds]|bypass` and its error policy.
        commit_queue: Option<crate::tls::NorthCommitQueueOptions>,
        /// Optional `|` filters chained after `commit dry-run`.
        filters: Vec<OutputFilter>,
    },
    /// `<path> [<value>]` in configuration mode.
    Define {
        /// Node written.
        target: NorthboundTarget,
        /// Value of a leaf; `None` for a container or list entry.
        value: Option<String>,
    },
    /// `no <path>`.
    Delete {
        /// Node deleted.
        target: NorthboundTarget,
    },
    /// `validate`.
    Validate,
    /// `commit ...`.
    Commit {
        /// `confirmed [<seconds>]`.
        confirmed: Option<u32>,
        /// `comment <text>`.
        comment: Option<String>,
        /// `label <text>`.
        label: Option<String>,
        /// `dry-run`.
        without_effect: bool,
        /// `commit-queue async|sync [seconds]|bypass` and its error policy.
        commit_queue: Option<crate::tls::NorthCommitQueueOptions>,
    },
    /// `abort`.
    Abandon,
    /// `rollback configuration <n>` (relative index from newest commit: `0` = latest, `1` = previous).
    Back(CommitNumber),
    /// `rollback configuration id <commit-id>` (explicit commit number from `show commit list`).
    BackById(CommitNumber),
    /// `top`.
    Root,
    /// `up`.
    Mount,
    /// `exit` / `end`: leaves the mode, or the session to operational mode.
    Exit,
    /// `?` or `help`.
    Help,
    /// A YANG action command.
    Action {
        /// Path of the action.
        target: NorthboundTarget,
        /// Arguments canonicalized in input order.
        arguments: Vec<(String, String)>,
    },
    /// A write or delete across several instances.
    MultipleTargets {
        /// Targeted instances.
        targets: Vec<NorthboundTarget>,
        /// Value of the targeted leaf, if it exists.
        value: Option<String>,
        /// `true` for a delete.
        deletion: bool,
    },
}

impl std::fmt::Debug for CliCommand {
    /// Command name; the value of a `Define` (which may be a secret: key,
    /// configuration password) and the texts of `commit` are never written.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliCommand::Empty => f.write_str("Empty"),
            CliCommand::Show { source, .. } => write!(f, "Show({source:?})"),
            CliCommand::Configure => f.write_str("Configure"),
            CliCommand::ConfigureExclusive => f.write_str("ConfigureExclusive"),
            CliCommand::ConfigurePrivate => f.write_str("ConfigurePrivate"),
            CliCommand::Rebase => f.write_str("Rebase"),
            CliCommand::TerminalLength(len) => write!(f, "TerminalLength({len})"),
            CliCommand::CommitDryRun { outformat, .. } => {
                write!(f, "CommitDryRun({outformat:?})")
            }
            CliCommand::Define { target, .. } => write!(f, "Define({target:?}, value hidden)"),
            CliCommand::Delete { target } => write!(f, "Delete({target:?})"),
            CliCommand::Validate => f.write_str("Validate"),
            CliCommand::Commit { without_effect, .. } => {
                write!(f, "Commit(without_effect={without_effect})")
            }
            CliCommand::Abandon => f.write_str("Abandon"),
            CliCommand::Back(version) => write!(f, "Back({version:?})"),
            CliCommand::BackById(version) => write!(f, "BackById({version:?})"),
            CliCommand::Root => f.write_str("Root"),
            CliCommand::Mount => f.write_str("Up"),
            CliCommand::Exit => f.write_str("Exit"),
            CliCommand::Help => f.write_str("Help"),
            CliCommand::Action { target, .. } => write!(f, "Action({target:?})"),
            CliCommand::MultipleTargets {
                targets, deletion, ..
            } => write!(f, "MultipleTargets({}, deletion={deletion})", targets.len()),
        }
    }
}

/// Parse error of a line: where, what, and what was expected (to display `^`).
///
/// ```
/// use nos_north::cli_interactive::analysis::AnalysisError;
///
/// let e = AnalysisError { position: 3, message: "unknown command".to_owned(), expected_all: vec!["show".to_owned()] };
/// assert!(e.to_string().contains("position 3"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} (position {position})")]
pub struct AnalysisError {
    /// Byte offset of the faulty word in the line.
    pub position: usize,
    /// What is wrong, without copying a value.
    pub message: String,
    /// Words allowed at this point, sorted.
    pub expected_all: Vec<String>,
}

/// **First pass**, pure and schema-free: the device the line
/// (or the current position of the `context`) enters, if any. Used
/// to load the right schema before [`parse_line`] or [`complete_now`]. Body: WP418.
///
/// # Errors
///
/// [`AnalysisError`]: malformed device identifier.
///
/// ```no_run
/// use nos_north::cli_interactive::analysis::{targeted_device, CliContext};
///
/// let id = targeted_device("devices device r1 config", &CliContext::new());
/// assert!(id.is_ok());
/// ```
pub fn targeted_device(
    line: &str,
    context: &CliContext,
) -> Result<Option<DeviceId>, AnalysisError> {
    if let Some(position) = position_control(line) {
        return Err(error(position, "control character not allowed", vec![]));
    }
    if comment_incomplete(line) {
        return Err(error(line.len(), "comment /* */ not closed", vec![]));
    }
    let line = remove_comment(line);
    let body = first_unquoted_pipe(line)
        .map(|position| &line[..position])
        .unwrap_or(line);
    let mut ts = lex(body)?;
    // `n` is the abbreviation of `no` (only command starting with `n`): same tokens as the parser.
    if let Some(first) = ts.first_mut()
        && first.text == "n"
    {
        first.text = "no".to_owned();
    }
    device_from_tokens(&ts, context)
}

fn device_from_tokens(
    ts: &[Token],
    context: &CliContext,
) -> Result<Option<DeviceId>, AnalysisError> {
    // The prefix is also recognized right after `show` (and `do show`, possible configuration source
    // or `commit changes`).
    let mut i = usize::from(ts.first().is_some_and(|t| t.text == "do"));
    if ts.get(i).is_some_and(|t| t.text == "show") {
        i += 1;
        while ts.get(i).is_some_and(|t| {
            resolve_prefix(
                &t.text,
                &[
                    "running-config",
                    "configuration",
                    "candidate",
                    "full-configuration",
                    "running",
                ],
            )
            .is_some()
        }) {
            i += 1;
        }
        if ts.get(i).is_some_and(|t| t.text == "commit")
            && ts.get(i + 1).is_some_and(|t| t.text == "changes")
        {
            i += 2;
        }
    } else {
        i = 0;
    }
    let ts = ts.get(i..).unwrap_or(&[]);
    if let Some(start) = device_prefix_start(ts) {
        return DeviceId::new(&ts[start + 2].text)
            .map(Some)
            .map_err(|_| error(ts[start + 2].start, "invalid device identifier", vec![]));
    }
    if let Some(NorthboundTarget::Device { id, .. }) = &context.position {
        return Ok(Some(id.clone()));
    }
    Ok(None)
}

fn device_prefix_start(ts: &[Token]) -> Option<usize> {
    let start = usize::from(ts.first().is_some_and(|t| {
        matches!(
            t.text.as_str(),
            "no" | "delete" | "revert" | "copy" | "rename" | "insert" | "move"
        )
    }));
    (ts.len() >= start + 4
        && ts[start].text == "devices"
        && ts[start + 1].text == "device"
        && ts[start + 3].text == "config")
        .then_some(start)
}

/// Parses a line. Pure function, never panics on any input. Words are
/// compared by unambiguous prefix (as in a C-style CLI); an ambiguity is an
/// error listing the possible words. The path is resolved in **two
/// passes**: [`targeted_device`] (pure, schema-free) tells whether the line enters `devices device <id> config`; the
/// caller then loads the schema of that device (`Core::schema_device`) and passes it here as
/// `schema_device` (`None` if the line stays in the server tree). Body: WP418.
///
/// # Errors
///
/// [`AnalysisError`].
///
/// ```no_run
/// use nos_north::cli_interactive::analysis::{parse_line, CliCommand, CliContext};
///
/// # fn example(schema: &nos_yang::context::YangContext) {
/// let c = parse_line("", &CliContext::new(), schema, None);
/// assert_eq!(c, Ok(CliCommand::Empty));
/// # }
/// ```
pub fn parse_line(
    line: &str,
    context: &CliContext,
    schema_server: &YangContext,
    schema_device: Option<&YangContext>,
) -> Result<CliCommand, AnalysisError> {
    parse_internal(line, context, schema_server, schema_device, false)
}
fn parse_internal(
    line: &str,
    context: &CliContext,
    schema_server: &YangContext,
    schema_device: Option<&YangContext>,
    target_show: bool,
) -> Result<CliCommand, AnalysisError> {
    if line.len() >= 1_048_576 {
        return Err(error(0, "line too long (limit 1 MiB)", vec![]));
    }
    if let Some(position) = position_control(line) {
        return Err(error(position, "control character not allowed", vec![]));
    }
    if comment_incomplete(line) {
        return Err(error(line.len(), "comment /* */ not closed", vec![]));
    }
    let line = remove_comment(line);
    let (body, filters) = split_pipe(line)?;
    let mut ts = lex(body)?;
    if ts.is_empty() {
        if !filters.is_empty() {
            return Err(error(0, "a filter requires a show command", vec![]));
        }
        return Ok(CliCommand::Empty);
    }
    if target_show
        && ts.len() == 1
        && ["show", "do", "no", "top", "up", "commit", "validate", "end"]
            .contains(&ts[0].text.as_str())
    {
        return Err(error(
            ts[0].start,
            "built-in command not allowed in a show target",
            vec![],
        ));
    }
    let commands: &[&str] = if context.mode == ModeCli::Operational {
        &["configure", "exit", "help", "quit", "show", "terminal"]
    } else {
        &[
            "abort",
            "commit",
            "configure",
            "do",
            "end",
            "exit",
            "help",
            "no",
            "rebase",
            "revert",
            "rollback",
            "show",
            "top",
            "up",
            "validate",
        ]
    };
    let first_raw_len = ts[0].raw_len;
    if !ts[0].text.is_empty() {
        let candidates = commands
            .iter()
            .filter(|word| word.starts_with(&ts[0].text))
            .copied()
            .collect::<Vec<_>>();
        let schema_position = context.position.as_ref();
        let schema_local =
            if schema_position.is_some_and(|p| matches!(p, NorthboundTarget::Device { .. })) {
                schema_device.unwrap_or(schema_server)
            } else {
                schema_server
            };
        let schema_children = schema_position
            .and_then(|p| node_position(schema_local, p.path()))
            .map(|n| n.children_data())
            .unwrap_or_else(|| schema_local.roots());
        let schema_exact = schema_children.iter().any(|n| n.name() == ts[0].text);
        if ts[0].text.len() == 1 && !schema_exact {
            let schema_matches = schema_children
                .iter()
                .filter(|n| n.name().starts_with(&ts[0].text))
                .map(|n| n.name().to_owned())
                .collect::<Vec<_>>();
            if !candidates.is_empty() && !schema_matches.is_empty() {
                let mut expected = candidates
                    .iter()
                    .map(|x| (*x).to_owned())
                    .collect::<Vec<_>>();
                expected.extend(schema_matches);
                return Err(error(ts[0].start, "ambiguous prefix", expected));
            }
        }
        if candidates.len() == 1 && !schema_exact {
            ts[0].text = candidates[0].to_owned();
        }
    }
    let word = |i: usize| ts.get(i).map(|x| x.text.as_str()).unwrap_or("");
    if target_show && ["no", "do", "show"].contains(&word(0)) {
        return Err(error(
            ts[0].start,
            "built-in command not allowed in a show target",
            vec![],
        ));
    }
    let command_show = word(0) == "show" || (word(0) == "do" && word(1) == "show");
    let command_commit =
        context.mode == ModeCli::Configuration && !target_show && word(0) == "commit";
    if !filters.is_empty() && !command_show {
        if !command_commit {
            return Err(error(ts[0].start, "output filters require show", vec![]));
        }
        if filters.iter().any(|flt| {
            matches!(
                flt,
                OutputFilter::Select(_)
                    | OutputFilter::Deselect(_)
                    | OutputFilter::Compare(_)
                    | OutputFilter::Tabular
                    | OutputFilter::Display(_)
            )
        }) {
            return Err(error(
                ts[0].start,
                "output filter reserved for show",
                vec![],
            ));
        }
    }
    if !target_show
        && (word(0) == "terminal"
            || (ts.len() >= 2
                && !word(0).is_empty()
                && "terminal".starts_with(word(0))
                && !word(1).is_empty()
                && "length".starts_with(word(1))))
    {
        return parse_terminal(&ts);
    }
    if context.mode == ModeCli::Operational
        && !target_show
        && !word(0).is_empty()
        && "configure".starts_with(word(0))
    {
        return parse_configure(&ts);
    }
    if context.mode == ModeCli::Configuration && !target_show && word(0) == "do" {
        let rest_body = &body[ts[0].start + first_raw_len..];
        let nested = lex(rest_body)?;
        if nested.first().is_some_and(|t| t.text == "do") {
            return Err(error(ts[0].start, "nested do not allowed", vec![]));
        }
        let rest = &line[ts[0].start + first_raw_len..];
        let offset = ts[0].start.saturating_add(first_raw_len);
        return parse_internal(
            rest,
            &CliContext::new(),
            schema_server,
            schema_device,
            false,
        )
        .map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        });
    }
    if !target_show && (word(0) == "?" || word(0) == "help") && ts.len() == 1 {
        return Ok(CliCommand::Help);
    }
    if !target_show && (word(0) == "exit" || word(0) == "quit" || word(0) == "end") && ts.len() == 1
    {
        return Ok(CliCommand::Exit);
    }
    if word(0) == "configure" && ts.len() == 1 && context.mode == ModeCli::Operational {
        return Ok(CliCommand::Configure);
    }
    if context.mode == ModeCli::Configuration {
        match word(0) {
            "configure" if !target_show => {
                return Err(error(ts[0].start, "configure is already active", vec![]));
            }
            "top" if ts.len() == 1 && !target_show => return Ok(CliCommand::Root),
            "up" if ts.len() == 1 && !target_show => return Ok(CliCommand::Mount),
            "validate" if ts.len() == 1 && !target_show => return Ok(CliCommand::Validate),
            "abort" | "revert" if ts.len() == 1 && !target_show => {
                return Ok(CliCommand::Abandon);
            }
            "rebase" if !target_show => {
                if ts.len() != 1 {
                    return Err(error(
                        ts[1].start,
                        "unexpected arguments after rebase",
                        vec![],
                    ));
                }
                return Ok(CliCommand::Rebase);
            }
            "commit" if !target_show => return parse_commit(&ts, filters),
            "rollback" if !target_show && word(1) == "configuration" && ts.len() == 3 => {
                return word(2)
                    .parse::<u64>()
                    .map(|n| CliCommand::Back(CommitNumber(n)))
                    .map_err(|_| error(ts[2].start, "invalid rollback index", vec![]));
            }
            "rollback"
                if !target_show
                    && word(1) == "configuration"
                    && word(2) == "id"
                    && ts.len() == 4 =>
            {
                return word(3)
                    .parse::<u64>()
                    .map(|n| CliCommand::BackById(CommitNumber(n)))
                    .map_err(|_| error(ts[3].start, "invalid commit id", vec![]));
            }
            "show" if !target_show => {
                return parse_show(
                    body,
                    &ts,
                    context,
                    schema_server,
                    schema_device,
                    filters,
                    SourceShow::Candidate,
                );
            }
            _ => {}
        }
    } else {
        match word(0) {
            "show" if !target_show => {
                return parse_show(
                    body,
                    &ts,
                    context,
                    schema_server,
                    schema_device,
                    filters,
                    SourceShow::Running,
                );
            }
            "configure" => {
                return Err(error(
                    ts[0].start,
                    "unexpected arguments after configure",
                    vec![],
                ));
            }
            _ => {}
        }
    }
    let mut start = 0;
    let deletion = word(0) == "no";
    if deletion {
        start = 1;
    }
    let prefix_device = device_prefix_start(&ts).is_some();
    let device_ref = device_from_tokens(&ts, context)?
        .or_else(|| context.position.as_ref().and_then(|c| c.device().cloned()));
    let (schema, base) = if let Some(id) = device_ref {
        let s = schema_device.ok_or_else(|| error(0, "device schema required", vec![]))?;
        (
            s,
            if prefix_device {
                NorthboundTarget::Device {
                    id,
                    path: DataPath::root(),
                }
            } else {
                context
                    .position
                    .clone()
                    .unwrap_or(NorthboundTarget::Device {
                        id,
                        path: DataPath::root(),
                    })
            },
        )
    } else {
        (
            schema_server,
            context
                .position
                .clone()
                .unwrap_or_else(|| NorthboundTarget::Server(DataPath::root())),
        )
    };
    if let NorthboundTarget::Device { .. } = &base
        && schema_device.is_none()
    {
        return Err(error(0, "device schema required", vec![]));
    }
    let mut idx = start;
    // Input prefix into the server/device.
    let explicit_start = usize::from(deletion);
    let explicit_device = device_prefix_start(&ts).is_some();
    if explicit_device {
        idx = explicit_start + 4;
    }
    let base_schema = if base.path().is_root() {
        None
    } else {
        node_position(schema, base.path())
    };
    let mut current = base_schema;
    let mut path = base.path().clone();
    let mut n = 0;
    while idx < ts.len() {
        let children = if let Some(p) = current {
            p.children_data()
        } else {
            schema.roots()
        };
        let node = match resolve_word(&children, &ts[idx].text) {
            Ok(x) => x,
            Err(v) => {
                return Err(error(
                    ts[idx].start,
                    if v.len() > 1 {
                        "ambiguous word"
                    } else {
                        "unknown or unexpected word"
                    },
                    v,
                ));
            }
        };
        if context.mode == ModeCli::Configuration && !node.is_config() && !target_show {
            return Err(error(
                ts[idx].start,
                "node is read-only in configuration mode",
                vec![],
            ));
        }
        let module = Some(node.module());
        idx += 1;
        let pred = match node.kind() {
            NodeKind::List => {
                let keys = node.keys();
                let mut vals = Vec::new();
                for key in keys {
                    if idx >= ts.len() && target_show {
                        break;
                    }
                    if idx >= ts.len() {
                        return Err(error(
                            line.len(),
                            "missing list key",
                            vec![key.name().to_owned()],
                        ));
                    }
                    let val = &ts[idx];
                    if !val.cite && (val.text.contains("..") || val.text.contains(',')) {
                        let parts = val.text.split(',').collect::<Vec<_>>();
                        if parts.len() > 100000 {
                            return Err(error(val.start, "range too large", vec![]));
                        }
                        idx += 1;
                        if context.mode == ModeCli::Operational && word(0) != "show" {
                            return Err(error(
                                val.start,
                                "range write reserved for configuration mode",
                                vec![],
                            ));
                        }
                        return parse_multi(
                            RangeTarget {
                                base: base.clone(),
                                path: path.clone(),
                                show: target_show,
                                node,
                                module,
                                key,
                                previous_keys: vals,
                                deletion,
                                pos: val.start,
                            },
                            parts,
                            ts.get(idx..).unwrap_or(&[]),
                        );
                    }
                    vals.push((
                        key.name().to_owned(),
                        key.canonize(&val.text)
                            .map_err(|_| error(val.start, "invalid list key", vec![]))?
                            .text,
                    ));
                    idx += 1;
                }
                Predicate::Keys(vals)
            }
            NodeKind::LeavesList => {
                if idx >= ts.len() && target_show {
                    Predicate::NoneValue
                } else {
                    if idx >= ts.len() {
                        return Err(error(
                            line.len(),
                            "leaf-list value expected",
                            vec!["value".into()],
                        ));
                    }
                    let v = if ts[idx].text == "[" {
                        idx += 1;
                        let mut values = Vec::new();
                        while idx < ts.len() && ts[idx].text != "]" {
                            values.push(ts[idx].text.clone());
                            idx += 1;
                        }
                        if idx >= ts.len() || values.is_empty() {
                            return Err(error(
                                line.len(),
                                "incomplete list of values",
                                vec!["]".into()],
                            ));
                        }
                        idx += 1;
                        values
                            .into_iter()
                            .map(|value| {
                                node.canonize(&value).map(|v| v.text).map_err(|_| {
                                    error(
                                        ts[idx.saturating_sub(1)].start,
                                        "invalid leaf-list value",
                                        vec![],
                                    )
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?
                            .join(" ")
                    } else if ts[idx].text.starts_with('[') {
                        let mut values = vec![
                            ts[idx]
                                .text
                                .trim_start_matches('[')
                                .trim_end_matches(']')
                                .to_owned(),
                        ];
                        idx += 1;
                        while idx < ts.len() && !ts[idx - 1].text.ends_with(']') {
                            values.push(ts[idx].text.trim_end_matches(']').to_owned());
                            idx += 1;
                        }
                        if !ts
                            .get(idx.saturating_sub(1))
                            .is_some_and(|x| x.text.ends_with(']'))
                        {
                            return Err(error(
                                line.len(),
                                "incomplete list of values",
                                vec!["]".into()],
                            ));
                        }
                        values
                            .into_iter()
                            .filter(|x| !x.is_empty())
                            .collect::<Vec<_>>()
                            .into_iter()
                            .map(|value| {
                                node.canonize(&value).map(|v| v.text).map_err(|_| {
                                    error(
                                        ts[idx.saturating_sub(1)].start,
                                        "invalid leaf-list value",
                                        vec![],
                                    )
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?
                            .join(" ")
                    } else {
                        let v = node
                            .canonize(&ts[idx].text)
                            .map_err(|_| error(ts[idx].start, "invalid leaf-list value", vec![]))?
                            .text;
                        idx += 1;
                        v
                    };
                    Predicate::DataValue(v)
                }
            }
            _ => Predicate::NoneValue,
        };
        let mut steps = path.steps().to_vec();
        steps.push(Step::new_value(module, node.name(), pred));
        path = DataPath::from_steps(steps);
        current = Some(node);
        n += 1;
        match node.kind() {
            NodeKind::Leaf => {
                if deletion && idx >= ts.len() {
                    if context.mode == ModeCli::Operational {
                        return Err(error(
                            ts.last().map(|t| t.start).unwrap_or(0),
                            "deletion reserved for configuration mode",
                            vec![],
                        ));
                    }
                    let target = with_path(base, path);
                    return Ok(CliCommand::Delete { target });
                }
                if node.leaf_type().map(|t| t.kind()) == Some(TypeKind::Empty) {
                    if idx < ts.len() {
                        return Err(error(
                            ts[idx].start,
                            "this leaf does not accept a value",
                            vec![],
                        ));
                    }
                    break;
                }
                if idx >= ts.len() && target_show {
                    let target = with_path(base, path);
                    return Ok(CliCommand::Define {
                        target,
                        value: None,
                    });
                }
                if idx >= ts.len() {
                    return Err(error(
                        line.len(),
                        "missing value",
                        vec![
                            format!(
                                "{:?}",
                                node.leaf_type()
                                    .map(|t| t.kind())
                                    .unwrap_or(TypeKind::Chain)
                            )
                            .to_lowercase(),
                        ],
                    ));
                }
                let val = &ts[idx];
                if val.text.chars().any(char::is_control) {
                    return Err(error(
                        val.start,
                        "value containing a control character",
                        vec![],
                    ));
                }
                let v = node
                    .canonize(&val.text)
                    .map_err(|_| {
                        let expected = node
                            .leaf_type()
                            .map(|t| t.enumerations().into_iter().map(|x| x.0).collect())
                            .unwrap_or_default();
                        error(val.start, "invalid value for the YANG type", expected)
                    })?
                    .text;
                idx += 1;
                if idx < ts.len() {
                    return Err(error(
                        ts[idx].start,
                        "unexpected word after the value",
                        vec![],
                    ));
                }
                let target = with_path(base, path);
                if context.mode == ModeCli::Operational && !target_show {
                    return Err(error(
                        val.start,
                        "an assignment requires configuration mode",
                        vec!["configure".into()],
                    ));
                }
                return Ok(if n > 0 {
                    if deletion {
                        CliCommand::Delete { target }
                    } else {
                        CliCommand::Define {
                            target,
                            value: Some(v),
                        }
                    }
                } else {
                    CliCommand::Empty
                });
            }
            NodeKind::Action => {
                if deletion {
                    return Err(error(
                        ts[idx.saturating_sub(1)].start,
                        "an action cannot be deleted",
                        vec![],
                    ));
                }
                let mut arguments = Vec::new();
                if idx < ts.len() {
                    let parent_arg = node
                        .children_data()
                        .into_iter()
                        .find(|n| n.name() == "input")
                        .unwrap_or(node);
                    while idx < ts.len() {
                        let children = parent_arg.children_data();
                        let arg = resolve_word(&children, &ts[idx].text)
                            .map_err(|att| error(ts[idx].start, "unknown action argument", att))?;
                        idx += 1;
                        if idx >= ts.len() {
                            return Err(error(
                                line.len(),
                                "missing argument value",
                                vec![arg.name().to_owned()],
                            ));
                        }
                        let value = arg
                            .canonize(&ts[idx].text)
                            .map_err(|_| error(ts[idx].start, "invalid argument value", vec![]))?
                            .text;
                        arguments.push((arg.name().to_owned(), value));
                        idx += 1;
                    }
                }
                return Ok(CliCommand::Action {
                    target: with_path(base, path),
                    arguments,
                });
            }
            _ => {}
        }
    }
    if n == 0 {
        if target_show && explicit_device && !deletion {
            return Ok(CliCommand::Define {
                target: with_path(base, path),
                value: None,
            });
        }
        return Err(error(
            ts.get(start).map(|t| t.start).unwrap_or(0),
            "unknown command",
            schema.roots().iter().map(|x| x.name().to_owned()).collect(),
        ));
    }
    let target = with_path(base, path);
    if context.mode == ModeCli::Operational && !target_show {
        return Err(error(
            line.len(),
            "an assignment requires configuration mode",
            vec!["configure".into()],
        ));
    }
    if deletion {
        Ok(CliCommand::Delete { target })
    } else {
        Ok(CliCommand::Define {
            target,
            value: None,
        })
    }
}

/// Kind of a completion proposal.
///
/// ```
/// use nos_north::cli_interactive::analysis::ProposalKind;
///
/// assert_ne!(ProposalKind::Command, ProposalKind::Node);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalKind {
    /// CLI command.
    Command,
    /// YANG node.
    Node,
    /// Possible value (enumeration, boolean, `leafref`).
    DataValue,
}

/// A completion proposal.
///
/// ```
/// use nos_north::cli_interactive::analysis::{ProposalKind, Proposal};
///
/// let p = Proposal { text: "interface".to_owned(), help: None, kind: ProposalKind::Node };
/// assert_eq!(p.text, "interface");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// Proposed word.
    pub text: String,
    /// Short description (`description` YANG, first sentence).
    pub help: Option<String>,
    /// Kind.
    pub kind: ProposalKind,
}

/// Proposes the possible words at the end of `line_before_cursor` (tab key or `?`),
/// sorted, without duplicates. From YANG: children of the current
/// node, values of an enumeration. Pure function. Body: WP418.
///
/// ```no_run
/// use nos_north::cli_interactive::analysis::{complete_now, CliContext};
///
/// # fn example(schema: &nos_yang::context::YangContext) {
/// let proposals = complete_now("show conf", &CliContext::new(), schema, None);
/// println!("{}", proposals.len());
/// # }
/// ```
pub fn complete_now(
    line_before_cursor: &str,
    context: &CliContext,
    schema_server: &YangContext,
    schema_device: Option<&YangContext>,
) -> Vec<Proposal> {
    if line_before_cursor.len() > 1_048_576 {
        return vec![];
    }
    if position_control(line_before_cursor).is_some() {
        return vec![];
    }
    if let Some(p) = last_pipe_unquoted(line_before_cursor) {
        return complete_pipe(line_before_cursor, p);
    }
    let (body, pipe) = match split_pipe(line_before_cursor) {
        Ok(x) => x,
        Err(_) => return vec![],
    };
    let help_question = body.trim_end().ends_with('?');
    let text = if help_question {
        body.trim_end().trim_end_matches('?')
    } else {
        body
    };
    let ts = match lex(text) {
        Ok(x) => x,
        Err(_) => return vec![],
    };
    if !pipe.is_empty() || body.trim_end().ends_with('|') {
        return complete_pipe(
            line_before_cursor,
            line_before_cursor.len().saturating_sub(1),
        );
    }
    let path_prefix = if help_question || text.ends_with(char::is_whitespace) {
        String::new()
    } else {
        ts.last().map(|x| x.text.clone()).unwrap_or_default()
    };
    let complete = if path_prefix.is_empty() {
        &ts[..]
    } else {
        &ts[..ts.len().saturating_sub(1)]
    };
    if complete.is_empty() {
        let command: &[&str] = if context.mode == ModeCli::Operational {
            &[
                "configure",
                "devices",
                "exit",
                "help",
                "logout",
                "quit",
                "services",
                "show",
                "terminal",
                "who",
            ]
        } else {
            &[
                "abort", "commit", "copy", "delete", "devices", "do", "end", "exit", "help",
                "insert", "load", "logout", "move", "no", "rebase", "rename", "revert", "rollback",
                "show", "terminal", "top", "up", "validate", "who",
            ]
        };
        let mut props = prop_words(
            command
                .iter()
                .map(|s| (*s).to_owned())
                .filter(|s| s.starts_with(&path_prefix))
                .collect(),
            "CLI command",
            ProposalKind::Command,
        );
        if context.mode == ModeCli::Operational
            && schema_server.module_ref("nos-cluster").is_some()
            && "cluster".starts_with(&path_prefix)
        {
            props.push(Proposal {
                text: "cluster".to_owned(),
                help: Some("Cluster administration".to_owned()),
                kind: ProposalKind::Command,
            });
            props.sort_by(|a, b| a.text.cmp(&b.text));
        }
        if context.mode == ModeCli::Configuration {
            let schema_local = if context
                .position
                .as_ref()
                .is_some_and(|p| matches!(p, NorthboundTarget::Device { .. }))
            {
                schema_device.unwrap_or(schema_server)
            } else {
                schema_server
            };
            let parent = context
                .position
                .as_ref()
                .filter(|p| !p.path().is_root())
                .and_then(|p| node_position(schema_local, p.path()));
            let children = parent
                .map(|n| n.children_data())
                .unwrap_or_else(|| schema_local.roots());
            let config_children = children
                .into_iter()
                .filter(|n| n.is_config())
                .collect::<Vec<_>>();
            let mut counts = std::collections::BTreeMap::<&str, usize>::new();
            for n in &config_children {
                *counts.entry(n.name()).or_default() += 1;
            }
            props.extend(
                config_children
                    .into_iter()
                    .filter(|n| n.name().starts_with(&path_prefix))
                    .map(|n| Proposal {
                        text: if counts.get(n.name()).copied().unwrap_or(0) > 1 {
                            format!("{}:{}", n.module(), n.name())
                        } else {
                            n.name().to_owned()
                        },
                        help: description_help(n.description()),
                        kind: ProposalKind::Node,
                    }),
            );
            props.sort_by(|a, b| a.text.cmp(&b.text));
            props.dedup_by(|a, b| a.text == b.text);
        }
        return props;
    }
    let first = complete[0].text.as_str();
    if context.mode == ModeCli::Operational && first == "configure" {
        return if complete.len() == 1 {
            prop_words(
                ["exclusive", "private"]
                    .into_iter()
                    .filter(|w| w.starts_with(&path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "Configuration session mode",
                ProposalKind::Command,
            )
        } else {
            vec![]
        };
    }
    if first == "terminal" {
        return match complete.len() {
            1 => prop_words(
                ["length"]
                    .into_iter()
                    .filter(|w| w.starts_with(&path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "Set terminal page length",
                ProposalKind::Command,
            ),
            2 if complete[1].text == "length" && path_prefix.is_empty() => vec![Proposal {
                text: "<0..512>".to_owned(),
                help: Some("Lines per page (0 disables pagination)".to_owned()),
                kind: ProposalKind::DataValue,
            }],
            _ => vec![],
        };
    }
    if first == "logout" {
        return match complete.len() {
            1 => prop_words(
                ["session"]
                    .into_iter()
                    .filter(|w| w.starts_with(&path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "Close another session",
                ProposalKind::Command,
            ),
            2 if complete[1].text == "session" && path_prefix.is_empty() => vec![Proposal {
                text: "<session-id>".to_owned(),
                help: Some("Session identifier".to_owned()),
                kind: ProposalKind::DataValue,
            }],
            _ => vec![],
        };
    }
    if context.mode == ModeCli::Configuration && first == "load" {
        return match complete.len() {
            1 => prop_words(
                ["merge", "replace"]
                    .into_iter()
                    .filter(|w| w.starts_with(&path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "Load mode",
                ProposalKind::Command,
            ),
            2 if matches!(complete[1].text.as_str(), "merge" | "replace") => prop_words(
                ["terminal"]
                    .into_iter()
                    .filter(|w| w.starts_with(&path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "Read configuration from terminal",
                ProposalKind::Command,
            ),
            _ => vec![],
        };
    }
    if context.mode == ModeCli::Configuration && first == "commit" {
        return complete_commit(complete, &path_prefix);
    }
    if context.mode == ModeCli::Configuration && first == "rollback" {
        return match complete.len() {
            1 => prop_words(
                ["configuration"]
                    .into_iter()
                    .filter(|x| x.starts_with(&path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "rollback command",
                ProposalKind::Command,
            ),
            2 if complete[1].text == "configuration" => {
                let mut props = Vec::new();
                if path_prefix.is_empty() {
                    props.push(Proposal {
                        text: "<rollback-index>".to_owned(),
                        help: Some("Relative rollback index (0 = latest, 1 = previous)".to_owned()),
                        kind: ProposalKind::DataValue,
                    });
                }
                if "id".starts_with(&path_prefix) {
                    props.push(Proposal {
                        text: "id".to_owned(),
                        help: Some("Roll back to an explicit commit number".to_owned()),
                        kind: ProposalKind::Command,
                    });
                }
                props
            }
            3 if complete[1].text == "configuration"
                && complete[2].text == "id"
                && path_prefix.is_empty() =>
            {
                vec![Proposal {
                    text: "<commit-id>".to_owned(),
                    help: Some("Commit number from show commit list".to_owned()),
                    kind: ProposalKind::DataValue,
                }]
            }
            _ => vec![],
        };
    }
    let has_do = first == "do" && context.mode == ModeCli::Configuration;
    if has_do && complete.len() == 1 {
        let mut words: Vec<String> = [
            "configure",
            "devices",
            "exit",
            "help",
            "quit",
            "services",
            "show",
        ]
        .into_iter()
        .filter(|x| x.starts_with(&path_prefix))
        .map(str::to_owned)
        .collect();
        if schema_server.module_ref("nos-cluster").is_some() && "cluster".starts_with(&path_prefix)
        {
            words.push("cluster".to_owned());
            words.sort();
        }
        return prop_words(words, "CLI command", ProposalKind::Command);
    }
    if schema_server.module_ref("nos-cluster").is_some()
        && ((context.mode == ModeCli::Operational && first == "cluster")
            || (has_do && complete.get(1).is_some_and(|t| t.text == "cluster")))
    {
        let offset = usize::from(has_do);
        let after = &complete[offset + 1..];
        return match after.len() {
            0 => prop_words(
                [
                    "add-node",
                    "read-only",
                    "remove-node",
                    "transfer-leadership",
                ]
                .into_iter()
                .filter(|w| w.starts_with(&path_prefix))
                .map(str::to_owned)
                .collect(),
                "Cluster action",
                ProposalKind::Command,
            ),
            1 if after[0].text == "read-only" => prop_words(
                ["false", "true"]
                    .into_iter()
                    .filter(|w| w.starts_with(&path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "Enable or disable cluster read-only mode",
                ProposalKind::DataValue,
            ),
            _ => vec![],
        };
    }
    if has_do
        && complete.len() >= 2
        && matches!(
            complete[1].text.as_str(),
            "configure" | "exit" | "help" | "quit"
        )
    {
        return vec![];
    }
    let mode_show =
        first == "show" || (has_do && complete.get(1).is_some_and(|t| t.text == "show"));
    let mut extra_commands: Vec<(&str, &str)> = Vec::new();
    let mut idx = 0usize;
    let edit_verb = if !mode_show && context.mode == ModeCli::Configuration {
        match first {
            "no" | "delete" | "revert" | "copy" | "rename" | "insert" | "move" => Some(first),
            _ => None,
        }
    } else {
        None
    };
    if mode_show {
        let show_pos = usize::from(has_do);
        let after = &complete[show_pos + 1..];
        if after.is_empty() {
            let choices = [
                "candidate",
                "cli",
                "commit",
                "configuration",
                "devices",
                "full-configuration",
                "history",
                "packages",
                "running-config",
            ];
            let mut props = prop_words(
                choices
                    .into_iter()
                    .filter(|x| x.starts_with(&path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "show command",
                ProposalKind::Command,
            );
            if schema_server.module_ref("nos-cluster").is_some()
                && "cluster".starts_with(&path_prefix)
            {
                props.push(Proposal {
                    text: "cluster".to_owned(),
                    help: Some("Show Raft cluster status".to_owned()),
                    kind: ProposalKind::Command,
                });
            }
            let scope_schema = if !has_do
                && context
                    .position
                    .as_ref()
                    .is_some_and(|p| matches!(p, NorthboundTarget::Device { .. }))
            {
                schema_device
            } else {
                Some(schema_server)
            };
            if let Some(schema) = scope_schema {
                let parent = if has_do {
                    None
                } else {
                    context
                        .position
                        .as_ref()
                        .filter(|p| !p.path().is_root())
                        .and_then(|p| node_position(schema, p.path()))
                };
                props.extend(complete_schema_children(
                    schema,
                    parent,
                    &path_prefix,
                    false,
                ));
                props.sort_by(|a, b| a.text.cmp(&b.text));
                props.dedup_by(|a, b| a.text == b.text);
            }
            return props;
        }
        match after[0].text.as_str() {
            "cli" => return vec![],
            "resource-pools"
                if (context.mode == ModeCli::Operational || has_do)
                    && schema_server.module_ref("nos-resource-manager").is_some() =>
            {
                return match after.len() {
                    1 => prop_words(
                        ["allocations", "id", "ip"]
                            .into_iter()
                            .filter(|w| w.starts_with(&path_prefix))
                            .map(str::to_owned)
                            .collect(),
                        "Resource pool view",
                        ProposalKind::Command,
                    ),
                    2 if matches!(after[1].text.as_str(), "id" | "ip") => {
                        if path_prefix.is_empty() {
                            vec![Proposal {
                                text: "<pool>".to_owned(),
                                help: Some("Resource pool name".to_owned()),
                                kind: ProposalKind::DataValue,
                            }]
                        } else {
                            vec![]
                        }
                    }
                    3 if matches!(after[1].text.as_str(), "id" | "ip") => prop_words(
                        ["allocations"]
                            .into_iter()
                            .filter(|w| w.starts_with(&path_prefix))
                            .map(str::to_owned)
                            .collect(),
                        "Show active and draining allocations",
                        ProposalKind::Command,
                    ),
                    _ => vec![],
                };
            }
            "cluster" if schema_server.module_ref("nos-cluster").is_some() => {
                return if after.len() == 1 {
                    prop_words(
                        ["status"]
                            .into_iter()
                            .filter(|w| w.starts_with(&path_prefix))
                            .map(str::to_owned)
                            .collect(),
                        "Show Raft cluster status",
                        ProposalKind::Command,
                    )
                } else {
                    vec![]
                };
            }
            "history" => {
                return if after.len() == 1 && path_prefix.is_empty() {
                    vec![Proposal {
                        text: "<number>".to_owned(),
                        help: Some("Maximum number of history entries".to_owned()),
                        kind: ProposalKind::DataValue,
                    }]
                } else {
                    vec![]
                };
            }
            "commit" => match after.len() {
                1 => {
                    return prop_words(
                        ["changes", "list"]
                            .into_iter()
                            .filter(|w| w.starts_with(&path_prefix))
                            .map(str::to_owned)
                            .collect(),
                        "Commit view",
                        ProposalKind::Command,
                    );
                }
                2 if after[1].text == "list" => {
                    return if path_prefix.is_empty() {
                        vec![Proposal {
                            text: "<number>".to_owned(),
                            help: Some("Maximum number of commits".to_owned()),
                            kind: ProposalKind::DataValue,
                        }]
                    } else {
                        vec![]
                    };
                }
                _ if after.get(1).is_some_and(|t| t.text == "changes") => {
                    idx = show_pos + 3;
                    if idx == complete.len() {
                        extra_commands.push(("devices", "Device configurations"));
                    }
                }
                _ => return vec![],
            },
            "configuration" => {
                if after.len() == 1 {
                    idx = show_pos + 2;
                    extra_commands.push(("commit", "Commit changes or history"));
                    extra_commands.push(("devices", "Device configurations"));
                    extra_commands.push(("running", "Running configuration"));
                } else if after[1].text == "commit" {
                    match after.len() {
                        2 => {
                            return prop_words(
                                ["changes", "list"]
                                    .into_iter()
                                    .filter(|w| w.starts_with(&path_prefix))
                                    .map(str::to_owned)
                                    .collect(),
                                "Commit view",
                                ProposalKind::Command,
                            );
                        }
                        3 if after[2].text == "list" => {
                            return if path_prefix.is_empty() {
                                vec![Proposal {
                                    text: "<number>".to_owned(),
                                    help: Some("Maximum number of commits".to_owned()),
                                    kind: ProposalKind::DataValue,
                                }]
                            } else {
                                vec![]
                            };
                        }
                        _ if after.get(2).is_some_and(|t| t.text == "changes") => {
                            idx = show_pos + 4;
                            if idx == complete.len() {
                                extra_commands.push(("devices", "Device configurations"));
                            }
                        }
                        _ => return vec![],
                    }
                } else if after[1].text == "running" {
                    idx = show_pos + 3;
                    if idx == complete.len() {
                        extra_commands.push(("devices", "Device configurations"));
                    }
                } else {
                    idx = show_pos + 2;
                }
            }
            "running-config" | "full-configuration" | "candidate" => {
                idx = show_pos + 2;
                if idx == complete.len() {
                    extra_commands.push(("devices", "Device configurations"));
                }
            }
            _ => {
                idx = show_pos + 1;
            }
        }
    } else if edit_verb.is_some() {
        idx = 1;
        if first == "no" && complete.len() == 1 {
            extra_commands.push(("devices", "Device management"));
        }
    } else if matches!(
        first,
        "configure"
            | "exit"
            | "quit"
            | "help"
            | "abort"
            | "end"
            | "up"
            | "validate"
            | "who"
            | "rebase"
    ) {
        return vec![];
    }
    let device_start = complete.get(idx..).and_then(device_prefix_start);
    let explicit_device = device_start.is_some();
    let schema = if explicit_device {
        idx += device_start.unwrap_or(0) + 4;
        let Some(s) = schema_device else {
            return vec![];
        };
        s
    } else if !has_do
        && context
            .position
            .as_ref()
            .is_some_and(|p| matches!(p, NorthboundTarget::Device { .. }))
    {
        let Some(s) = schema_device else {
            return vec![];
        };
        s
    } else {
        schema_server
    };
    let mut parent: Option<NodeSchema<'_>> = if explicit_device || has_do {
        None
    } else {
        context
            .position
            .as_ref()
            .filter(|c| !c.path().is_root())
            .and_then(|c| node_position(schema, c.path()))
    };
    let mut waiting_value: Option<NodeSchema<'_>> = None;
    let mut at_list_entry = false;
    while idx < complete.len() {
        at_list_entry = false;
        let children = if let Some(p) = parent {
            p.children_data()
        } else {
            schema.roots()
        };
        let (node, _) = match resolve_word(&children, &complete[idx].text) {
            Ok(x) => (x, ()),
            Err(_) => return vec![],
        };
        if node.kind() == NodeKind::List {
            idx += 1;
            for key in node.keys() {
                if idx >= complete.len() {
                    if !path_prefix.is_empty() {
                        return vec![];
                    }
                    return vec![Proposal {
                        text: format!("<{}>", key.name()),
                        help: Some("Key value expected".into()),
                        kind: ProposalKind::DataValue,
                    }];
                }
                idx += 1;
            }
            at_list_entry = true;
        } else if node.kind() == NodeKind::Leaf {
            waiting_value = Some(node);
            idx += 1;
            if idx < complete.len() {
                idx += 1;
                waiting_value = None;
            }
        } else {
            idx += 1;
        }
        parent = Some(node);
    }
    if let Some(n) = waiting_value {
        if n.leaf_type().is_some_and(|t| t.kind() == TypeKind::Empty) {
            return vec![];
        }
        let mut vals = if let Some(t) = n.leaf_type() {
            match t.kind() {
                TypeKind::Enumeration => t.enumerations().into_iter().map(|x| x.0).collect(),
                TypeKind::Boolean => vec!["false".into(), "true".into()],
                _ => vec![],
            }
        } else {
            vec![]
        };
        vals.sort();
        if vals.is_empty() {
            vals.push(format!(
                "<{}>",
                n.leaf_type()
                    .map(|t| format!("{:?}", t.kind()).to_lowercase())
                    .unwrap_or_else(|| "value".into())
            ));
        }
        return vals
            .into_iter()
            .filter(|x| x.starts_with(&path_prefix))
            .map(|text| Proposal {
                text,
                help: Some(format!(
                    "YANG value: {}",
                    n.leaf_type()
                        .map(|t| format!("{:?}", t.kind()).to_lowercase())
                        .unwrap_or_default()
                )),
                kind: ProposalKind::DataValue,
            })
            .collect();
    }
    let config_only = context.mode == ModeCli::Configuration && !mode_show && !has_do;
    let mut proposals = complete_schema_children(schema, parent, &path_prefix, config_only);
    for (word, help) in extra_commands {
        if word.starts_with(&path_prefix) && !proposals.iter().any(|p| p.text == word) {
            proposals.push(Proposal {
                text: word.to_owned(),
                help: Some(help.to_owned()),
                kind: ProposalKind::Command,
            });
        }
    }
    if at_list_entry {
        match edit_verb {
            Some("insert" | "move") => {
                for word in ["first", "last"] {
                    if word.starts_with(&path_prefix) {
                        proposals.push(Proposal {
                            text: word.to_owned(),
                            help: Some("Target position in ordered-by user list".to_owned()),
                            kind: ProposalKind::Command,
                        });
                    }
                }
            }
            Some("copy" | "rename") if path_prefix.is_empty() => {
                proposals.push(Proposal {
                    text: "<destination-key>".to_owned(),
                    help: Some("New list entry key".to_owned()),
                    kind: ProposalKind::DataValue,
                });
            }
            _ => {}
        }
    }
    proposals.sort_by(|a, b| a.text.cmp(&b.text));
    proposals.dedup_by(|a, b| a.text == b.text);
    proposals
}

fn complete_pipe(line_before_cursor: &str, pipe_pos: usize) -> Vec<Proposal> {
    let before = line_before_cursor[..pipe_pos].trim_start();
    let is_show = before.starts_with("show")
        || before.strip_prefix("do").is_some_and(|rest| {
            rest.starts_with(char::is_whitespace) && rest.trim_start().starts_with("show")
        });
    let raw_after = line_before_cursor.get(pipe_pos + 1..).unwrap_or("");
    let help_question = raw_after.trim_end().ends_with('?');
    let after = if help_question {
        raw_after.trim_end().trim_end_matches('?')
    } else {
        raw_after
    };
    let ends_space = help_question || after.is_empty() || after.ends_with(char::is_whitespace);
    let tokens = match lex(after) {
        Ok(tokens) => tokens,
        Err(_) => return vec![],
    };
    let prefix = if ends_space {
        ""
    } else {
        tokens.last().map(|t| t.text.as_str()).unwrap_or("")
    };
    let complete = if ends_space {
        &tokens[..]
    } else {
        &tokens[..tokens.len().saturating_sub(1)]
    };
    let before_words: Vec<&str> = before.split_whitespace().collect();
    let show_idx = usize::from(before_words.first() == Some(&"do"));
    let is_show_cfg_or_cand = before_words.get(show_idx) == Some(&"show")
        && matches!(
            before_words.get(show_idx + 1).copied(),
            Some("configuration" | "candidate")
        );
    if complete.is_empty() {
        let mut available = vec![
            "count", "display", "exclude", "include", "more", "nomore", "tab",
        ];
        if is_show {
            available.extend(["de-select", "select"]);
        }
        if !prefix.is_empty() || is_show_cfg_or_cand {
            available.push("match");
            if is_show {
                available.push("compare");
            }
        }
        return prop_words(
            available
                .into_iter()
                .filter(|x| x.starts_with(prefix))
                .map(str::to_owned)
                .collect(),
            "Output filter",
            ProposalKind::Command,
        );
    }
    match complete[0].text.as_str() {
        "display" if complete.len() == 1 => prop_words(
            ["curly-braces", "json", "keypath", "xml", "xpath"]
                .into_iter()
                .filter(|x| x.starts_with(prefix))
                .map(str::to_owned)
                .collect(),
            "Display format",
            ProposalKind::Command,
        ),
        "include" => match complete.len() {
            1 => {
                let mut props = prop_words(
                    ["-c"]
                        .into_iter()
                        .filter(|x| x.starts_with(prefix))
                        .map(str::to_owned)
                        .collect(),
                    "Context lines around match",
                    ProposalKind::Command,
                );
                if prefix.is_empty() {
                    props.push(Proposal {
                        text: "<pattern>".to_owned(),
                        help: Some("Text or regular expression to match".to_owned()),
                        kind: ProposalKind::DataValue,
                    });
                }
                props
            }
            2 if complete[1].text == "-c" && prefix.is_empty() => vec![Proposal {
                text: "<lines>".to_owned(),
                help: Some("Number of context lines".to_owned()),
                kind: ProposalKind::DataValue,
            }],
            3 if complete[1].text == "-c" && prefix.is_empty() => vec![Proposal {
                text: "<pattern>".to_owned(),
                help: Some("Text or regular expression to match".to_owned()),
                kind: ProposalKind::DataValue,
            }],
            _ => vec![],
        },
        "exclude" if complete.len() == 1 && prefix.is_empty() => vec![Proposal {
            text: "<pattern>".to_owned(),
            help: Some("Text or regular expression to exclude".to_owned()),
            kind: ProposalKind::DataValue,
        }],
        "select" | "de-select" if complete.len() == 1 && prefix.is_empty() => vec![Proposal {
            text: "<field>".to_owned(),
            help: Some("Field expression".to_owned()),
            kind: ProposalKind::DataValue,
        }],
        "match" if complete.len() == 1 && prefix.is_empty() => vec![Proposal {
            text: "<regex>".to_owned(),
            help: Some("Bounded regular expression to match".to_owned()),
            kind: ProposalKind::DataValue,
        }],
        "compare" if is_show => match complete.len() {
            1 => prop_words(
                ["rollback", "running"]
                    .into_iter()
                    .filter(|x| x.starts_with(prefix))
                    .map(str::to_owned)
                    .collect(),
                "Comparison target",
                ProposalKind::Command,
            ),
            2 if complete[1].text == "rollback" && prefix.is_empty() => vec![Proposal {
                text: "<commit-number>".to_owned(),
                help: Some("Number of commits back to compare against".to_owned()),
                kind: ProposalKind::DataValue,
            }],
            _ => vec![],
        },
        _ => vec![],
    }
}

fn complete_commit(complete: &[Token], path_prefix: &str) -> Vec<Proposal> {
    if complete.len() == 1 {
        let choices = [
            "and-quit",
            "check",
            "comment",
            "confirmed",
            "dry-run",
            "label",
        ];
        return prop_words(
            choices
                .into_iter()
                .filter(|x| x.starts_with(path_prefix))
                .map(str::to_owned)
                .collect(),
            "Commit option",
            ProposalKind::Command,
        );
    }
    if matches!(complete[1].text.as_str(), "check" | "and-quit") {
        return vec![];
    }
    if complete.len() == 2 && complete[1].text == "commit-queue" {
        return prop_words(
            ["async", "bypass", "sync"]
                .into_iter()
                .filter(|mode| mode.starts_with(path_prefix))
                .map(str::to_owned)
                .collect(),
            "Commit queue dispatch mode",
            ProposalKind::Command,
        );
    }
    if complete.len() == 3
        && complete[1].text == "commit-queue"
        && matches!(complete[2].text.as_str(), "async" | "sync" | "bypass")
    {
        return prop_words(
            ["error-option"]
                .into_iter()
                .filter(|option| option.starts_with(path_prefix))
                .map(str::to_owned)
                .collect(),
            "Commit queue error policy",
            ProposalKind::Command,
        );
    }
    let mut used = std::collections::HashSet::new();
    let mut iter = complete[1..].iter().peekable();
    let mut after_confirmed = false;
    while let Some(tok) = iter.next() {
        after_confirmed = false;
        match tok.text.as_str() {
            "dry-run" => {
                if !used.insert("dry-run") {
                    return vec![];
                }
            }
            "outformat" => {
                if !used.contains("dry-run") || !used.insert("outformat") {
                    return vec![];
                }
                match iter.next() {
                    Some(fmt_tok) => {
                        if !matches!(fmt_tok.text.as_str(), "cli" | "native" | "xml") {
                            return vec![];
                        }
                    }
                    None => {
                        return prop_words(
                            ["cli", "native", "xml"]
                                .into_iter()
                                .filter(|fmt| fmt.starts_with(path_prefix))
                                .map(str::to_owned)
                                .collect(),
                            "Dry-run output format",
                            ProposalKind::Command,
                        );
                    }
                }
            }
            "confirmed" => {
                if !used.insert("confirmed") {
                    return vec![];
                }
                if iter
                    .peek()
                    .is_some_and(|next| next.text.parse::<u32>().is_ok())
                {
                    let _ = iter.next();
                } else if iter.peek().is_none() {
                    after_confirmed = true;
                }
            }
            "commit-queue" => {
                if !used.insert("commit-queue") {
                    return vec![];
                }
                let Some(mode_tok) = iter.next() else {
                    return vec![];
                };
                let mode = mode_tok.text.as_str();
                if !matches!(mode, "async" | "sync" | "bypass") {
                    return vec![];
                }
                if mode == "sync"
                    && iter
                        .peek()
                        .is_some_and(|next| next.text.parse::<u64>().is_ok())
                {
                    let _ = iter.next();
                }
                if iter.peek().is_some_and(|next| next.text == "error-option") {
                    let _ = iter.next();
                    if iter.next().is_none() || !used.insert("error-option") {
                        return vec![];
                    }
                }
            }
            "comment" => {
                if !used.insert("comment") {
                    return vec![];
                }
                if iter.next().is_none() {
                    return if path_prefix.is_empty() {
                        vec![Proposal {
                            text: "<comment>".to_owned(),
                            help: Some("Commit comment text".to_owned()),
                            kind: ProposalKind::DataValue,
                        }]
                    } else {
                        vec![]
                    };
                }
            }
            "label" => {
                if !used.insert("label") {
                    return vec![];
                }
                if iter.next().is_none() {
                    return if path_prefix.is_empty() {
                        vec![Proposal {
                            text: "<label>".to_owned(),
                            help: Some("Commit label text".to_owned()),
                            kind: ProposalKind::DataValue,
                        }]
                    } else {
                        vec![]
                    };
                }
            }
            _ => return vec![],
        }
    }
    let mut base_options = vec!["comment", "confirmed", "dry-run", "label"];
    if used.contains("dry-run") {
        base_options.push("outformat");
    }
    let mut props = prop_words(
        base_options
            .into_iter()
            .filter(|opt| !used.contains(opt) && opt.starts_with(path_prefix))
            .map(str::to_owned)
            .collect(),
        "Commit option",
        ProposalKind::Command,
    );
    if after_confirmed && path_prefix.is_empty() {
        props.push(Proposal {
            text: "<seconds>".to_owned(),
            help: Some("Confirmation timeout in seconds".to_owned()),
            kind: ProposalKind::DataValue,
        });
        props.sort_by(|a, b| a.text.cmp(&b.text));
    }
    props
}

fn complete_schema_children(
    schema: &YangContext,
    parent: Option<NodeSchema<'_>>,
    path_prefix: &str,
    config_only: bool,
) -> Vec<Proposal> {
    let children = if let Some(p) = parent {
        p.children_data()
    } else {
        schema.roots()
    };
    let module_unique = children
        .first()
        .map(|first| children.iter().all(|node| node.module() == first.module()))
        .unwrap_or(true);
    let mut names = std::collections::HashMap::<&str, usize>::new();
    if !module_unique {
        for node in &children {
            *names.entry(node.name()).or_default() += 1;
        }
    }
    let mut proposals = Vec::new();
    for node in children {
        if config_only && !node.is_config() {
            continue;
        }
        let name = node.name().to_owned();
        if !name.starts_with(path_prefix) {
            continue;
        }
        let duplicate = !module_unique && names.get(name.as_str()).copied().unwrap_or(0) > 1;
        let text = if duplicate {
            format!("{}:{}", node.module(), name)
        } else {
            name
        };
        proposals.push(Proposal {
            text,
            help: description_help(node.description()),
            kind: ProposalKind::Node,
        });
    }
    proposals.sort_by(|a, b| a.text.cmp(&b.text));
    proposals.dedup_by(|a, b| a.text == b.text);
    proposals
}

#[derive(Clone)]
struct Token {
    text: String,
    start: usize,
    raw_len: usize,
    cite: bool,
}
fn error(position: usize, message: &str, mut expected_all: Vec<String>) -> AnalysisError {
    expected_all.sort();
    expected_all.dedup();
    AnalysisError {
        position,
        message: message.to_owned(),
        expected_all,
    }
}
fn position_control(s: &str) -> Option<usize> {
    s.char_indices().find_map(|(i, c)| {
        if c == '\n' && i > 0 && s.as_bytes()[i - 1] == b'\\' {
            None
        } else if c.is_control() {
            Some(i)
        } else {
            None
        }
    })
}
fn remove_comment(s: &str) -> &str {
    let b = s.as_bytes();
    let (mut q, mut esc) = (0u8, false);
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if esc {
            esc = false;
            i += 1;
            continue;
        }
        if c == b'\\' {
            esc = true;
            i += 1;
            continue;
        }
        if q != 0 {
            if c == q {
                q = 0;
            }
            i += 1;
            continue;
        }
        if c == b'\'' || c == b'"' {
            q = c;
            i += 1;
            continue;
        }
        if c == b'!' && (i == 0 || s[..i].chars().next_back().is_some_and(char::is_whitespace)) {
            return &s[..i];
        }
        if i + 1 < b.len() && c == b'/' && b[i + 1] == b'*' {
            let mut j = i + 2;
            while j + 1 < b.len() && !(b[j] == b'*' && b[j + 1] == b'/') {
                j += 1;
            }
            if j + 1 == b.len() {
                return &s[..i];
            }
            i = j + 2;
            continue;
        }
        i += 1;
    }
    s
}
fn comment_incomplete(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    let mut q = 0u8;
    while i + 1 < b.len() {
        if q != 0 {
            if b[i] == q {
                q = 0;
            }
            if b[i] == b'\\' {
                i += 1;
            }
            i += 1;
            continue;
        }
        if b[i] == b'\'' || b[i] == b'"' {
            q = b[i];
            i += 1;
            continue;
        }
        if b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= b.len() {
                return true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}
fn lex(s: &str) -> Result<Vec<Token>, AnalysisError> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        if let Some(cur_path) = s
            .get(i..)
            .and_then(|tail| tail.chars().next())
            .filter(|cur_path| cur_path.is_whitespace())
        {
            i += cur_path.len_utf8();
            continue;
        }
        if b[i] == b'!' {
            break;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < b.len() {
                i += 2;
            }
            continue;
        }
        let start = i;
        let mut v = String::new();
        let mut quote = 0u8;
        let mut cite = false;
        while i < b.len() {
            let c = b[i];
            if quote == 0
                && s.get(i..)
                    .and_then(|tail| tail.chars().next())
                    .is_some_and(char::is_whitespace)
            {
                break;
            }
            if c == b'\\' {
                i += 1;
                if i >= b.len() {
                    return Err(error(i - 1, "trailing backslash", vec![]));
                }
                let x = b[i];
                if matches!(x, b'8' | b'9') && !b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    return Err(error(i - 1, "invalid octal escape", vec![]));
                }
                if x == b'\n' {
                    i += 1;
                    while i < b.len()
                        && s.get(i..)
                            .and_then(|tail| tail.chars().next())
                            .is_some_and(char::is_whitespace)
                    {
                        i += s
                            .get(i..)
                            .and_then(|tail| tail.chars().next())
                            .map(char::len_utf8)
                            .unwrap_or(1);
                    }
                    continue;
                }
                if x >= 0x80 {
                    if let Some(cur_path) = s.get(i..).and_then(|tail| tail.chars().next()) {
                        v.push(cur_path);
                        i += cur_path.len_utf8();
                    } else {
                        i += 1;
                    }
                    continue;
                }
                v.push(match x {
                    b'n' => '\n',
                    b't' => '\t',
                    b'0'..=b'7' => {
                        let mut n = (x - b'0') as u32;
                        for _ in 0..2 {
                            if i + 1 < b.len() && (b'0'..=b'7').contains(&b[i + 1]) {
                                i += 1;
                                n = n * 8 + (b[i] - b'0') as u32;
                            }
                        }
                        char::from_u32(n).unwrap_or('\u{fffd}')
                    }
                    _ => x as char,
                });
                i += 1;
                continue;
            }
            if quote == 0 && (c == b'\'' || c == b'"') {
                quote = c;
                cite = true;
                i += 1;
                continue;
            }
            if quote == c {
                quote = 0;
                i += 1;
                continue;
            }
            if c >= 0x80 {
                if let Some(cur_path) = s.get(i..).and_then(|tail| tail.chars().next()) {
                    v.push(cur_path);
                    i += cur_path.len_utf8();
                } else {
                    i += 1;
                }
            } else {
                v.push(c as char);
                i += 1;
            }
        }
        if quote != 0 {
            return Err(error(start, "unclosed quote", vec![]));
        }
        if v.chars().any(char::is_control) {
            return Err(error(start, "control character not allowed", vec![]));
        }
        out.push(Token {
            text: v,
            start,
            raw_len: i.saturating_sub(start),
            cite,
        });
    }
    Ok(out)
}
fn split_pipe(s: &str) -> Result<(&str, Vec<OutputFilter>), AnalysisError> {
    let p = first_unquoted_pipe(s);
    let Some(pos) = p else {
        return Ok((s, Vec::new()));
    };
    let mut f = Vec::new();
    let rest = &s[pos + 1..];
    let parts = segments_pipe(rest);
    for (part, relative) in parts {
        let t = part.trim();
        if t.is_empty() {
            return Err(error(pos + 1 + relative, "empty filter", vec![]));
        }
        let offset = pos + 1 + relative + part.len().saturating_sub(part.trim_start().len());
        let ft = lex(t).map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        })?;
        let raw = ft.first().map(|x| x.text.as_str()).unwrap_or("");
        let v = ft.get(1).map(|x| x.text.as_str()).unwrap_or("");
        let pattern = ft.get(1).and_then(|token| {
            let end = token.start.checked_add(token.raw_len)?;
            let raw = t.get(token.start..end)?;
            Some(
                raw.strip_prefix('"')
                    .and_then(|x| x.strip_suffix('"'))
                    .or_else(|| raw.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                    .unwrap_or(raw),
            )
        });
        if ft.iter().any(|token| token.text.len() > 4096) {
            return Err(error(offset, "filter text too long", vec![]));
        }
        let known = [
            "begin",
            "compare",
            "count",
            "de-select",
            "display",
            "exclude",
            "head",
            "include",
            "linnum",
            "match",
            "more",
            "nomore",
            "select",
            "tab",
            "tail",
            "until",
        ];
        let exact = known.contains(&raw);
        let possible = known
            .iter()
            .filter(|x| x.starts_with(raw))
            .collect::<Vec<_>>();
        let k = if exact {
            raw
        } else if possible.len() == 1 {
            possible[0]
        } else {
            return Err(error(
                offset,
                "unknown or ambiguous filter",
                known.iter().map(|x| x.to_string()).collect(),
            ));
        };
        f.push(match k {
            "count" if ft.len() == 1 => OutputFilter::Tally,
            "linnum" if ft.len() == 1 => OutputFilter::Linnum,
            "nomore" if ft.len() == 1 => OutputFilter::WithoutPagination,
            "more" if ft.len() == 1 => OutputFilter::Pagination,
            "tab" if ft.len() == 1 => OutputFilter::Tabular,
            "include" if v == "-c" => {
                let n = ft
                    .get(2)
                    .and_then(|x| x.text.parse::<usize>().ok())
                    .filter(|n| *n <= 100_000)
                    .ok_or_else(|| error(offset, "invalid include context", vec![]))?;
                let text = ft
                    .get(3)
                    .map(|x| x.text.clone())
                    .filter(|x| !x.is_empty())
                    .ok_or_else(|| error(offset, "missing include text", vec![]))?;
                if ft.len() != 4 {
                    return Err(error(offset, "too many words after include", vec![]));
                }
                OutputFilter::IncludeContext(n, text)
            }
            "include"
                if pattern.is_some_and(|p| !p.is_empty() && regex_syntax_ok(p))
                    && ft.len() == 2 =>
            {
                OutputFilter::Include(pattern.unwrap_or(v).to_owned())
            }
            "exclude"
                if pattern.is_some_and(|p| !p.is_empty() && regex_syntax_ok(p))
                    && ft.len() == 2 =>
            {
                OutputFilter::Exclude(pattern.unwrap_or(v).to_owned())
            }
            "display" if ["json", "xml", "keypath", "xpath", "curly-braces"].contains(&v) => {
                if ft.len() != 2 {
                    return Err(error(offset, "too many words after display", vec![]));
                }
                OutputFilter::Display(v.to_owned())
            }
            "select" if !v.is_empty() && ft.len() == 2 => OutputFilter::Select(v.to_owned()),
            "de-select" if !v.is_empty() && ft.len() == 2 => OutputFilter::Deselect(v.to_owned()),
            "match" => {
                if ft.len() != 2 {
                    return Err(error(offset, "expected a single regex after match", vec![]));
                }
                let pat = pattern.unwrap_or(v);
                super::pipes::compile_bounded_regex(pat)
                    .map_err(|msg| error(offset, &msg, vec![]))?;
                OutputFilter::Match(pat.to_owned())
            }
            "head" => {
                if ft.len() != 2 {
                    return Err(error(offset, "expected a line count after head", vec![]));
                }
                let n = ft[1]
                    .text
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=100_000).contains(n))
                    .ok_or_else(|| error(offset, "invalid head line count (1..=100000)", vec![]))?;
                OutputFilter::Head(n)
            }
            "tail" => {
                if ft.len() != 2 {
                    return Err(error(offset, "expected a line count after tail", vec![]));
                }
                let n = ft[1]
                    .text
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=100_000).contains(n))
                    .ok_or_else(|| error(offset, "invalid tail line count (1..=100000)", vec![]))?;
                OutputFilter::Tail(n)
            }
            "begin" if pattern.is_some_and(|p| !p.is_empty()) && ft.len() == 2 => {
                OutputFilter::Begin(pattern.unwrap_or(v).to_owned())
            }
            "until" if pattern.is_some_and(|p| !p.is_empty()) && ft.len() == 2 => {
                OutputFilter::Until(pattern.unwrap_or(v).to_owned())
            }
            "compare" => match ft.len() {
                1 => OutputFilter::Compare(CompareTarget::Running),
                2 if !v.is_empty() && "running".starts_with(v) => {
                    OutputFilter::Compare(CompareTarget::Running)
                }
                3 if !v.is_empty() && "rollback".starts_with(v) => {
                    let steps = ft[2]
                        .text
                        .parse::<u64>()
                        .map_err(|_| error(offset, "invalid rollback commit number", vec![]))?;
                    OutputFilter::Compare(CompareTarget::Rollback(steps))
                }
                _ => {
                    return Err(error(
                        offset,
                        "invalid compare target",
                        vec!["rollback".into(), "running".into()],
                    ));
                }
            },
            _ => {
                return Err(error(
                    offset,
                    "unknown output filter",
                    vec![
                        "count".into(),
                        "exclude".into(),
                        "include".into(),
                        "nomore".into(),
                    ],
                ));
            }
        });
    }
    Ok((&s[..pos], f))
}
fn first_unquoted_pipe(s: &str) -> Option<usize> {
    let (mut quote, mut escaped) = (0u8, false);
    for (i, byte) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
        } else if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else if byte == b'\'' || byte == b'"' {
            quote = byte;
        } else if byte == b'|' {
            return Some(i);
        }
    }
    None
}
pub(super) fn lex_words(s: &str) -> Result<Vec<String>, AnalysisError> {
    if let Some(position) = position_control(s) {
        return Err(error(position, "control character not allowed", vec![]));
    }
    if comment_incomplete(s) {
        return Err(error(s.len(), "comment /* */ not closed", vec![]));
    }
    let clean = remove_comment(s);
    Ok(lex(clean)?.into_iter().map(|t| t.text).collect())
}

pub(crate) fn has_unquoted_pipe(s: &str) -> bool {
    last_pipe_unquoted(s).is_some()
}
fn last_pipe_unquoted(s: &str) -> Option<usize> {
    let (mut quote, mut escaped, mut found) = (0u8, false, None);
    for (i, byte) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
        } else if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else if byte == b'\'' || byte == b'"' {
            quote = byte;
        } else if byte == b'|' {
            found = Some(i);
        }
    }
    found
}
fn segments_pipe(s: &str) -> Vec<(&str, usize)> {
    let b = s.as_bytes();
    let (mut q, mut esc, mut start) = (0u8, false, 0usize);
    let mut out = Vec::new();
    for (i, &c) in b.iter().enumerate() {
        if esc {
            esc = false;
            continue;
        }
        if c == b'\\' {
            esc = true;
            continue;
        }
        if q != 0 {
            if c == q {
                q = 0;
            }
            continue;
        }
        if c == b'\'' || c == b'"' {
            q = c;
        } else if c == b'|' {
            out.push((&s[start..i], start));
            start = i + 1;
        }
    }
    out.push((&s[start..], start));
    out
}
/// Single-pass syntax check. Running the filter belongs to the consumer of the `OutputFilter`
/// type; patterns are bounded and this validation uses no backtracking engine.
fn regex_syntax_ok(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 4096 {
        return false;
    }
    let (mut depth, mut class, mut escaped, mut atom, mut quantifier, mut lazy) =
        (0usize, false, false, false, false, false);
    for cur_path in pattern.chars() {
        if escaped {
            if matches!(cur_path, '8' | '9') {
                return false;
            }
            escaped = false;
            atom = true;
            quantifier = false;
            lazy = false;
            continue;
        }
        if cur_path == '\\' {
            escaped = true;
            continue;
        }
        if class {
            if cur_path == ']' {
                class = false;
                atom = true;
                quantifier = false;
            }
            continue;
        }
        match cur_path {
            '[' => {
                class = true;
                atom = false;
                quantifier = false;
                lazy = false;
            }
            '(' => {
                depth += 1;
                atom = false;
                quantifier = false;
            }
            ')' if depth > 0 && atom => {
                depth -= 1;
                atom = true;
                quantifier = false;
            }
            ')' if depth > 0 => {
                depth -= 1;
                atom = true;
                quantifier = false;
                lazy = false;
            }
            ')' | '|' if !atom => return false,
            '|' => {
                atom = false;
                quantifier = false;
                lazy = false;
            }
            '*' | '+' | '?' if atom && !quantifier => {
                quantifier = true;
                lazy = false;
            }
            '?' if atom && quantifier && !lazy => lazy = true,
            '*' | '+' | '?' => return false,
            _ => {
                atom = true;
                quantifier = false;
                lazy = false;
            }
        }
    }
    !escaped && !class && depth == 0 && atom
}
fn with_path(base: NorthboundTarget, path: DataPath) -> NorthboundTarget {
    match base {
        NorthboundTarget::Server(_) => NorthboundTarget::Server(path),
        NorthboundTarget::Device { id, .. } => NorthboundTarget::Device { id, path },
    }
}
fn node_position<'a>(schema: &'a YangContext, path: &DataPath) -> Option<NodeSchema<'a>> {
    let mut s = String::new();
    for e in path.steps() {
        s.push('/');
        if let Some(m) = &e.module {
            s.push_str(m);
            s.push(':');
        }
        s.push_str(&e.name);
    }
    schema.node(&s).ok()
}
fn resolve_word<'a>(nodes: &[NodeSchema<'a>], word: &str) -> Result<NodeSchema<'a>, Vec<String>> {
    let (module, local) = word
        .split_once(':')
        .map(|(a, b)| (Some(a), b))
        .unwrap_or((None, word));
    let candidates = nodes
        .iter()
        .copied()
        .filter(|n| n.name().starts_with(local) && module.map(|m| m == n.module()).unwrap_or(true))
        .collect::<Vec<_>>();
    let exact_matches = candidates
        .iter()
        .filter(|n| n.name() == local)
        .copied()
        .collect::<Vec<_>>();
    if exact_matches.len() == 1 {
        return Ok(exact_matches[0]);
    }
    if exact_matches.len() > 1 {
        return Err(exact_matches
            .iter()
            .map(|n| format!("{}:{}", n.module(), n.name()))
            .collect());
    }
    if let Some(n) = candidates
        .iter()
        .find(|n| n.name() == local && module.map(|m| m == n.module()).unwrap_or(true))
    {
        return Ok(*n);
    }
    if candidates.len() == 1 {
        return Ok(candidates[0]);
    }
    if candidates.len() > 1 {
        let modules = candidates
            .iter()
            .map(|n| n.module())
            .collect::<std::collections::BTreeSet<_>>();
        return Err(candidates
            .iter()
            .map(|n| {
                if modules.len() == 1 {
                    n.name().to_owned()
                } else {
                    format!("{}:{}", n.module(), n.name())
                }
            })
            .collect());
    }
    Err(nodes.iter().map(|n| n.name().to_owned()).collect())
}
fn resolve_prefix<'a>(word: &str, options: &'a [&'a str]) -> Option<&'a str> {
    if word.is_empty() {
        return None;
    }
    let mut candidates = options.iter().copied().filter(|opt| opt.starts_with(word));
    let first = candidates.next()?;
    if first == word {
        return Some(first);
    }
    if candidates.next().is_none() {
        Some(first)
    } else {
        None
    }
}
fn prop_words(words: Vec<String>, help: &str, kind: ProposalKind) -> Vec<Proposal> {
    let mut m = words;
    m.sort();
    m.dedup();
    m.into_iter()
        .map(|text| Proposal {
            text,
            help: Some(help.to_owned()),
            kind,
        })
        .collect()
}

fn description_help(description: Option<&str>) -> Option<String> {
    let description = description?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if description.is_empty() {
        return None;
    }
    let end = description
        .find('.')
        .map(|position| position + 1)
        .unwrap_or(description.len());
    Some(description[..end].to_owned())
}
fn parse_configure(ts: &[Token]) -> Result<CliCommand, AnalysisError> {
    if ts.len() == 1 {
        return Ok(CliCommand::Configure);
    }
    if ts.len() > 2 {
        return Err(error(
            ts[2].start,
            "unexpected arguments after configure",
            vec![],
        ));
    }
    match resolve_prefix(&ts[1].text, &["exclusive", "private"]) {
        Some("exclusive") => Ok(CliCommand::ConfigureExclusive),
        Some("private") => Ok(CliCommand::ConfigurePrivate),
        _ => Err(error(
            ts[1].start,
            "unknown configure mode",
            vec!["exclusive".into(), "private".into()],
        )),
    }
}

fn parse_terminal(ts: &[Token]) -> Result<CliCommand, AnalysisError> {
    if ts.len() < 2 || ts[1].text.is_empty() || !"length".starts_with(&ts[1].text) {
        let pos = ts.get(1).map_or(ts[0].start, |t| t.start);
        return Err(error(
            pos,
            "expected 'length' after terminal",
            vec!["length".into()],
        ));
    }
    if ts.len() != 3 {
        let pos = ts.get(3).map_or(ts[1].start, |t| t.start);
        return Err(error(pos, "expected terminal length <0..512>", vec![]));
    }
    let len = ts[2]
        .text
        .parse::<u16>()
        .ok()
        .filter(|&n| n <= super::pipes::MAX_TERMINAL_LENGTH)
        .ok_or_else(|| {
            error(
                ts[2].start,
                "terminal length must be an integer between 0 and 512",
                vec![],
            )
        })?;
    Ok(CliCommand::TerminalLength(len))
}

fn parse_commit(ts: &[Token], filters: Vec<OutputFilter>) -> Result<CliCommand, AnalysisError> {
    if ts.len() == 2 && ts[1].text == "check" {
        if !filters.is_empty() {
            return Err(error(
                ts[0].start,
                "output filters on commit require dry-run",
                vec![],
            ));
        }
        return Ok(CliCommand::Validate);
    }
    let mut confirmed = None;
    let mut comment = None;
    let mut label = None;
    let mut without_effect = false;
    let mut outformat = None;
    let mut commit_queue = None;
    let mut seen_items = std::collections::HashSet::new();
    let mut iter = ts[1..].iter().peekable();
    while let Some(tok) = iter.next() {
        match tok.text.as_str() {
            "confirmed" => {
                if !seen_items.insert("confirmed") {
                    return Err(error(tok.start, "commit option repeated", vec![]));
                }
                if let Some(next) = iter.peek()
                    && let Ok(n) = next.text.parse::<u32>()
                {
                    if n == 0 {
                        return Err(error(next.start, "confirmed timeout is zero", vec![]));
                    }
                    confirmed = Some(n);
                    let _ = iter.next();
                }
                if confirmed.is_none() {
                    confirmed = Some(30);
                }
            }
            "dry-run" => {
                if !seen_items.insert("dry-run") {
                    return Err(error(tok.start, "commit option repeated", vec![]));
                }
                without_effect = true;
            }
            "outformat" => {
                if !seen_items.insert("outformat") {
                    return Err(error(tok.start, "commit option repeated", vec![]));
                }
                let Some(fmt_tok) = iter.next() else {
                    return Err(error(
                        tok.start,
                        "missing format after outformat",
                        vec!["cli".into(), "native".into(), "xml".into()],
                    ));
                };
                let parsed_fmt = match resolve_prefix(&fmt_tok.text, &["cli", "native", "xml"]) {
                    Some("cli") => DryRunOutformat::Cli,
                    Some("native") => DryRunOutformat::Native,
                    Some("xml") => DryRunOutformat::Xml,
                    _ => {
                        return Err(error(
                            fmt_tok.start,
                            "invalid dry-run outformat",
                            vec!["cli".into(), "native".into(), "xml".into()],
                        ));
                    }
                };
                outformat = Some(parsed_fmt);
            }
            "commit-queue" => {
                let Some(mode_tok) = iter.next() else {
                    return Err(error(tok.start, "unknown commit option", vec![]));
                };
                if !seen_items.insert("commit-queue") {
                    return Err(error(tok.start, "commit option repeated", vec![]));
                }
                let dispatch = match mode_tok.text.as_str() {
                    "async" => nos_txn::commit_queue::Dispatch::Asynchronous,
                    "sync" => nos_txn::commit_queue::Dispatch::Synchronous,
                    "bypass" => nos_txn::commit_queue::Dispatch::Bypass,
                    _ => return Err(error(mode_tok.start, "invalid commit-queue mode", vec![])),
                };
                let timeout = if dispatch == nos_txn::commit_queue::Dispatch::Synchronous
                    && let Some(next) = iter.peek()
                    && let Ok(seconds) = next.text.parse::<u64>()
                {
                    if seconds == 0 {
                        return Err(error(next.start, "commit-queue timeout is zero", vec![]));
                    }
                    let _ = iter.next();
                    Some(std::time::Duration::from_secs(seconds))
                } else {
                    None
                };
                let mut error_option = None;
                if iter.peek().is_some_and(|next| next.text == "error-option") {
                    let err_tok = iter.next().unwrap_or(tok);
                    let Some(val_tok) = iter.next() else {
                        return Err(error(err_tok.start, "invalid error-option", vec![]));
                    };
                    if !seen_items.insert("error-option") {
                        return Err(error(err_tok.start, "invalid error-option", vec![]));
                    }
                    error_option = Some(match val_tok.text.as_str() {
                        "continue-on-error" => nos_txn::commit_queue::ErrorOption::Continue,
                        "rollback-on-error" => nos_txn::commit_queue::ErrorOption::Rollback,
                        "stop-on-error" => nos_txn::commit_queue::ErrorOption::Stop,
                        _ => return Err(error(val_tok.start, "invalid error-option", vec![])),
                    });
                }
                commit_queue = Some(crate::tls::NorthCommitQueueOptions {
                    dispatch,
                    timeout,
                    error_option,
                    services: Vec::new(),
                });
            }
            "comment" | "label" => {
                let Some(val_tok) = iter.next() else {
                    return Err(error(tok.start, "unknown commit option", vec![]));
                };
                let key = tok.text.as_str();
                if !seen_items.insert(key) {
                    return Err(error(tok.start, "commit option repeated", vec![]));
                }
                let val = val_tok.text.clone();
                if key == "comment" {
                    comment = Some(val);
                } else {
                    label = Some(val);
                }
            }
            _ => return Err(error(tok.start, "unknown commit option", vec![])),
        }
    }
    if outformat.is_some() && !without_effect {
        return Err(error(ts[0].start, "outformat requires dry-run", vec![]));
    }
    if !filters.is_empty() && !without_effect {
        return Err(error(
            ts[0].start,
            "output filters on commit require dry-run",
            vec![],
        ));
    }
    if outformat.is_some() || !filters.is_empty() {
        return Ok(CliCommand::CommitDryRun {
            outformat: outformat.unwrap_or(DryRunOutformat::Cli),
            confirmed,
            comment,
            label,
            commit_queue,
            filters,
        });
    }
    Ok(CliCommand::Commit {
        confirmed,
        comment,
        label,
        without_effect,
        commit_queue,
    })
}
fn parse_show(
    line: &str,
    ts: &[Token],
    ctx: &CliContext,
    s: &YangContext,
    eq: Option<&YangContext>,
    f: Vec<OutputFilter>,
    src: SourceShow,
) -> Result<CliCommand, AnalysisError> {
    let mut i = 1;
    let mut source = src;
    let show_mode = ts.get(i).and_then(|x| {
        resolve_prefix(
            &x.text,
            &[
                "running-config",
                "configuration",
                "candidate",
                "full-configuration",
                "history",
                "commit",
            ],
        )
    });
    if let Some(mode) = show_mode.filter(|m| ["running-config", "configuration"].contains(m)) {
        source = if mode == "configuration" && ctx.mode == ModeCli::Configuration {
            SourceShow::Candidate
        } else {
            SourceShow::Running
        };
        i += 1;
        if mode == "configuration"
            && ts
                .get(i)
                .is_some_and(|x| x.text.eq_ignore_ascii_case("running"))
        {
            source = SourceShow::Running;
            i += 1;
        }
    } else if show_mode.is_some_and(|m| ["candidate", "full-configuration"].contains(&m)) {
        source = SourceShow::Candidate;
        i += 1;
    }
    let limit = if ts
        .get(i)
        .and_then(|x| resolve_prefix(&x.text, &["history"]))
        .is_some()
    {
        source = SourceShow::History;
        i += 1;
        let value = if i < ts.len() {
            Some(
                ts[i]
                    .text
                    .parse::<usize>()
                    .map_err(|_| error(ts[i].start, "invalid history limit", vec![]))?
                    .min(1000),
            )
        } else {
            Some(10)
        };
        i += usize::from(i < ts.len());
        value
    } else {
        None
    };
    if ts.get(i).is_some_and(|x| x.text == "commit")
        && ts.get(i + 1).is_some_and(|x| x.text == "changes")
    {
        source = SourceShow::Differences;
        i += 2;
    }
    let mut multiple_targets = Vec::new();
    let target = if i < ts.len() {
        let offset = ts[i].start;
        let sub_line = &line[offset..];
        let context = ctx;
        let ts_target = lex(sub_line)?;
        let prefix_device = device_prefix_start(&ts_target).is_some();
        let device_position = context
            .position
            .as_ref()
            .is_some_and(|c| matches!(c, NorthboundTarget::Device { .. }));
        let schema_target = if prefix_device || device_position {
            eq.ok_or_else(|| error(offset, "device schema required", vec![]))?
        } else {
            s
        };
        let target = parse_internal(
            sub_line,
            &CliContext {
                mode: ModeCli::Configuration,
                position: if prefix_device {
                    None
                } else {
                    context.position.clone()
                },
            },
            schema_target,
            eq,
            true,
        )
        .map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        })?;
        match target {
            CliCommand::Define { target, .. } | CliCommand::Delete { target } => Some(target),
            CliCommand::MultipleTargets { targets, .. } => {
                multiple_targets = targets;
                multiple_targets.first().cloned()
            }
            _ => None,
        }
    } else {
        None
    };
    if f.iter().any(|x| matches!(x, OutputFilter::Tabular)) {
        let Some(c) = &target else {
            return Err(error(
                ts.last().map(|x| x.start).unwrap_or(0),
                "tab requires a list",
                vec![],
            ));
        };
        let schema = eq.unwrap_or(s);
        let kind = node_position(schema, c.path()).map(|n| n.kind());
        if kind != Some(NodeKind::List) {
            return Err(error(
                ts.last().map(|x| x.start).unwrap_or(0),
                "tab requires a list",
                vec![],
            ));
        }
    }
    if ctx.mode != ModeCli::Operational
        && f.iter()
            .any(|x| matches!(x, OutputFilter::Select(_) | OutputFilter::Deselect(_)))
    {
        return Err(error(
            ts.last().map(|x| x.start).unwrap_or(0),
            "select reserved for operational mode",
            vec![],
        ));
    }
    Ok(CliCommand::Show {
        source,
        target,
        multiple_targets,
        limit,
        filters: f,
    })
}
/// Maximum length of an interval bound (padding zeros included).
const WIDTH_MAX_BOUND: usize = 64;
/// Maximum total bytes of values produced by an interval.
const BYTES_MAX_VALUES: usize = 4 * 1024 * 1024;
/// Maximum total bytes copied (remaining keys and words) across all targets of an interval.
const BYTES_MAX_COPIES: usize = 64 * 1024 * 1024;

struct RangeTarget<'a> {
    base: NorthboundTarget,
    /// Path already accumulated before the list (current position included).
    path: DataPath,
    /// True in the target of a `show`: keys and leaf value may remain partial.
    show: bool,
    node: NodeSchema<'a>,
    module: Option<&'a str>,
    key: NodeSchema<'a>,
    previous_keys: Vec<(String, String)>,
    deletion: bool,
    pos: usize,
}
fn parse_multi(
    spec: RangeTarget<'_>,
    parts: Vec<&str>,
    remains: &[Token],
) -> Result<CliCommand, AnalysisError> {
    let RangeTarget {
        base,
        path: parent_path,
        show,
        node,
        module,
        key,
        previous_keys,
        deletion,
        pos,
    } = spec;
    if node.keys().is_empty() {
        return Err(error(pos, "the list has no key", vec![]));
    }
    let mut values = Vec::new();
    let mut total = 0usize;
    let mut bytes = 0usize;
    for part in parts {
        if part.is_empty() {
            return Err(error(pos, "malformed range", vec![]));
        }
        if let Some((a, b)) = part.split_once("..") {
            if b.contains("..") || a.is_empty() || b.is_empty() {
                return Err(error(pos, "malformed range", vec![]));
            }
            if a.len() > WIDTH_MAX_BOUND || b.len() > WIDTH_MAX_BOUND {
                return Err(error(pos, "range bound too long", vec![]));
            }
            let (pa, na) = alpha_number(a);
            let (problem, count) = alpha_number(b);
            let problem = if problem.is_empty() {
                pa.clone()
            } else {
                problem
            };
            if pa != problem || na.is_none() || count.is_none() {
                return Err(error(pos, "incompatible interval bounds", vec![]));
            }
            let (start, end) = (na.unwrap_or(0), count.unwrap_or(0));
            if end < start {
                return Err(error(pos, "inverted range", vec![]));
            }
            let count = usize::try_from(end - start)
                .ok()
                .and_then(|n| n.checked_add(1))
                .unwrap_or(100001);
            total = total.checked_add(count).unwrap_or(100001);
            if total > 100000 {
                return Err(error(pos, "range above 100000 values", vec![]));
            }
            let value_width = a.len().max(pa.len().saturating_add(end.to_string().len()));
            bytes = bytes.saturating_add(count.saturating_mul(value_width));
            if bytes > BYTES_MAX_VALUES {
                return Err(error(pos, "range too large", vec![]));
            }
            for n in start..=end {
                let width = a.len().saturating_sub(pa.len());
                values.push(format!("{pa}{n:0width$}"));
            }
        } else {
            total = total.saturating_add(1);
            if total > 100000 {
                return Err(error(pos, "range above 100000 values", vec![]));
            }
            bytes = bytes.saturating_add(part.len());
            if bytes > BYTES_MAX_VALUES {
                return Err(error(pos, "range too large", vec![]));
            }
            values.push(part.to_owned());
        }
    }
    // Each target copies the previous keys and the remaining words: bounds this cost per target.
    let by_target = previous_keys
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .chain(remains.iter().map(|t| t.text.len()))
        .fold(0usize, usize::saturating_add);
    if by_target.saturating_mul(values.len()) > BYTES_MAX_COPIES {
        return Err(error(pos, "range too large", vec![]));
    }
    let mut targets = Vec::with_capacity(values.len());
    let mut value_leaf = None;
    for value in values {
        let canonical = key
            .canonize(&value)
            .map_err(|_| error(pos, "invalid range key", vec![]))?
            .text;
        let mut keys = previous_keys.clone();
        keys.push((key.name().to_owned(), canonical));
        let mut remaining_idx = 0usize;
        let keys_list = node.keys();
        while keys.len() < keys_list.len() {
            let Some(val) = remains.get(remaining_idx) else {
                if show {
                    break;
                }
                return Err(error(pos, "missing list key after the range", vec![]));
            };
            let key = keys_list[keys.len()];
            let canonical = key
                .canonize(&val.text)
                .map_err(|_| error(val.start, "invalid list key", vec![]))?
                .text;
            keys.push((key.name().to_owned(), canonical));
            remaining_idx += 1;
        }
        let mut steps = parent_path.steps().to_vec();
        steps.push(Step::new_value(module, node.name(), Predicate::Keys(keys)));
        let mut path = DataPath::from_steps(steps);
        let mut parent = Some(node);
        let mut i = remaining_idx;
        while i < remains.len() {
            let children = parent.map(|p| p.children_data()).unwrap_or_default();
            let child = resolve_word(&children, &remains[i].text)
                .map_err(|att| error(remains[i].start, "unknown range node", att))?;
            i += 1;
            let mut es = path.steps().to_vec();
            es.push(Step::new_value(
                Some(child.module()),
                child.name(),
                Predicate::NoneValue,
            ));
            path = DataPath::from_steps(es);
            parent = Some(child);
            if child.kind() == NodeKind::Leaf {
                if i < remains.len() {
                    let canonical = child.canonize(&remains[i].text).map_err(|_| {
                        error(
                            remains[i].start,
                            "value outside the YANG type domain",
                            vec![],
                        )
                    })?;
                    value_leaf = Some(canonical.text);
                    i += 1;
                } else if !show && child.leaf_type().map(|t| t.kind()) != Some(TypeKind::Empty) {
                    return Err(error(pos, "missing value after the range", vec![]));
                }
                if i < remains.len() {
                    return Err(error(
                        remains[i].start,
                        "unexpected word after the value",
                        vec![],
                    ));
                }
                break;
            }
        }
        targets.push(with_path(base.clone(), path));
    }
    Ok(CliCommand::MultipleTargets {
        targets,
        value: value_leaf,
        deletion,
    })
}

fn alpha_number(s: &str) -> (String, Option<u64>) {
    let split = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
    (s[..split].to_owned(), s[split..].parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use std::sync::OnceLock;

    const YANG: &str = r#"module t { yang-version 1.1; namespace "urn:t"; prefix t;
      container zone { leaf enabled { type boolean; } }
      container top {
        leaf name { type string; }
        leaf comment { type string; }
        leaf-list tags { type string; }
        leaf-list nums { type uint16; }
        list port { key "id"; leaf id { type uint32; } leaf mtu { type uint16; } }
        list link { key "src dst"; leaf src { type string; } leaf dst { type string; } leaf cost { type uint8; } }
        action restart { input { leaf delay { type uint8; } leaf other { type uint8; } } }
      }
    }"#;
    fn schema() -> &'static YangContext {
        static S: OnceLock<YangContext> = OnceLock::new();
        S.get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .expect("test schema")
        })
    }
    fn cfg() -> CliContext {
        CliContext {
            mode: ModeCli::Configuration,
            position: None,
        }
    }
    fn op() -> CliContext {
        CliContext::new()
    }
    fn analysis(line: &str, ctx: &CliContext) -> Result<CliCommand, AnalysisError> {
        parse_line(line, ctx, schema(), None)
    }

    #[test]
    fn refuse_nested_do_quickly() {
        // exigence: NSO-CLI-MODE-07
        let line = "show do ".repeat(100_000);
        assert!(analysis(&line, &op()).is_err());
    }

    #[test]
    fn device_prefix_written_priority() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let mut ctx = cfg();
        ctx.position = Some(NorthboundTarget::Device {
            id: DeviceId::new("r1").expect("id"),
            path: DataPath::root(),
        });
        assert_eq!(
            targeted_device("devices device r2 config interfaces", &ctx).expect("analysis"),
            Some(DeviceId::new("r2").expect("id"))
        );
        assert_eq!(
            targeted_device("no devices device r2 config interfaces", &ctx).expect("analysis"),
            Some(DeviceId::new("r2").expect("id"))
        );
        assert_eq!(
            targeted_device("show | include devices device r1 config", &op()).expect("analysis"),
            None
        );
        assert_eq!(
            targeted_device("top devices device r2 config", &op()).expect("analysis"),
            None
        );
    }

    #[test]
    fn configuration_completion_includes_load() {
        let proposals = complete_now("lo", &cfg(), schema(), None);
        assert!(proposals.iter().any(|proposal| proposal.text == "load"));
    }

    #[test]
    fn show_rejects_recursion_and_integrated_commands_in_target() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let line = "show ".repeat(50_000);
        let start = std::time::Instant::now();
        assert!(analysis(&line, &op()).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        for target in ["show", "do show", "top", "up", "commit", "validate", "end"] {
            assert!(
                analysis(&format!("show {target}"), &op()).is_err(),
                "{target}"
            );
        }
    }

    #[test]
    fn show_preserves_device_position() {
        // exigence: NSO-CLI-MODE-05
        let id = DeviceId::new("r1").expect("id");
        let mut ctx = CliContext {
            mode: ModeCli::Configuration,
            position: Some(NorthboundTarget::Device {
                id: id.clone(),
                path: DataPath::root(),
            }),
        };
        let CliCommand::Define {
            target: position, ..
        } = parse_line("top port 1", &ctx, schema(), Some(schema())).expect("position YANG")
        else {
            panic!("device position expected");
        };
        ctx.position = Some(position);
        let result = parse_line("show mtu", &ctx, schema(), Some(schema())).expect("show");
        let CliCommand::Show {
            target: Some(target),
            ..
        } = result
        else {
            panic!("show target expected");
        };
        assert!(matches!(
            &target,
            NorthboundTarget::Device { id: cible_id, .. } if cible_id == &id
        ));
        assert!(target.path().to_string().contains("mtu"));
    }

    #[test]
    fn completion_device_after_show_no_and_do_has_priority() {
        // exigence: NSO-CLI-COMPLETION-01
        for line in [
            "devices device r2 config top ",
            "show devices device r2 config top ",
            "no devices device r2 config top ",
        ] {
            let props = complete_now(line, &cfg(), schema(), Some(schema()));
            assert!(props.iter().any(|p| p.text == "name"), "{line}: {props:?}");
        }
        let mut nested = cfg();
        let CliCommand::Define { target, .. } = analysis("zone", &cfg()).expect("position YANG")
        else {
            panic!("YANG position expected");
        };
        nested.position = Some(target);
        let after_do = complete_now("do ", &nested, schema(), None);
        for expected in ["show", "configure", "exit"] {
            assert!(after_do.iter().any(|p| p.text == expected), "{after_do:?}");
        }
        assert!(after_do.iter().all(|p| p.text != "top"), "{after_do:?}");
        assert!(
            complete_now("", &cfg(), schema(), None)
                .iter()
                .any(|p| p.text == "do")
        );
    }

    #[test]
    fn range_first_key_of_double_list_and_missing_value() {
        // exigence: NSO-CLI-INTERVALLE-02
        let parsed = analysis("top link A1..A3 B cost 5", &cfg()).expect("first key range");
        let CliCommand::MultipleTargets { targets, value, .. } = parsed else {
            panic!("multiple targets expected");
        };
        assert_eq!(targets.len(), 3);
        assert!(targets.iter().all(|c| {
            let path = c.path().to_string();
            path.contains("src='A") && path.contains("dst='B'")
        }));
        assert_eq!(value.as_deref(), Some("5"));
        assert!(analysis("top port 1..3 mtu", &cfg()).is_err());
    }

    #[test]
    fn leaf_list_without_brackets_canonized() {
        // exigence: NSO-CLI-CONFIG-01
        let parsed = analysis("top tags abc", &cfg()).expect("leaf-list without brackets");
        let CliCommand::Define { target, .. } = parsed else {
            panic!("assignment expected");
        };
        assert!(target.path().to_string().contains("abc"));
        let parsed = analysis("top tags [1]", &cfg()).expect("bracketed leaf-list");
        let CliCommand::Define { target, .. } = parsed else {
            panic!("assignment expected");
        };
        assert!(target.path().to_string().contains("1"));
    }

    fn path_t(steps: Vec<(&str, Predicate)>) -> DataPath {
        DataPath::from_steps(
            steps
                .into_iter()
                .map(|(name, predicate)| Step::new_value(Some("t"), name, predicate))
                .collect(),
        )
    }

    fn keys(values: &[(&str, &str)]) -> Predicate {
        Predicate::Keys(
            values
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }

    fn position_r1(path: DataPath) -> CliContext {
        let mut ctx = cfg();
        ctx.position = Some(NorthboundTarget::Device {
            id: DeviceId::new("r1").expect("id"),
            path,
        });
        ctx
    }

    fn paths(targets: &[NorthboundTarget]) -> Vec<DataPath> {
        targets.iter().map(|c| c.path().clone()).collect()
    }

    #[test]
    fn leaf_list_glued_bracket_loses_final_bracket() {
        // exigence: NSO-CLI-CONFIG-01
        for (line, name) in [("top nums [1]", "nums"), ("top tags [1]", "tags")] {
            let CliCommand::Define { target, .. } = analysis(line, &cfg()).expect(line) else {
                panic!("assignment expected");
            };
            assert_eq!(
                target.path(),
                &path_t(vec![
                    ("top", Predicate::NoneValue),
                    (name, Predicate::DataValue("1".into()))
                ]),
                "{line}"
            );
        }
    }

    #[test]
    fn range_keeps_accumulated_path() {
        // exigence: NSO-CLI-INTERVALLE-02
        let CliCommand::MultipleTargets { targets, .. } =
            analysis("top link A1..A3 B cost 5", &cfg()).expect("range")
        else {
            panic!("multiple targets expected");
        };
        let expected = (1..=3)
            .map(|n| {
                path_t(vec![
                    ("top", Predicate::NoneValue),
                    ("link", keys(&[("src", &format!("A{n}")), ("dst", "B")])),
                    ("cost", Predicate::NoneValue),
                ])
            })
            .collect::<Vec<_>>();
        assert_eq!(paths(&targets), expected);
        let line = "devices device r2 config top port 1..2 mtu 5";
        let CliCommand::MultipleTargets { targets, .. } =
            parse_line(line, &cfg(), schema(), Some(schema())).expect("device range")
        else {
            panic!("multiple targets expected");
        };
        assert_eq!(
            targets,
            (1..=2)
                .map(|n| NorthboundTarget::Device {
                    id: DeviceId::new("r2").expect("id"),
                    path: path_t(vec![
                        ("top", Predicate::NoneValue),
                        ("port", keys(&[("id", &n.to_string())])),
                        ("mtu", Predicate::NoneValue),
                    ]),
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn show_range_keeps_path_and_accepts_partial_keys() {
        // exigence: NSO-CLI-INTERVALLE-02
        let CliCommand::Show {
            multiple_targets, ..
        } = analysis("show top port 1..3", &op()).expect("show range")
        else {
            panic!("show expected");
        };
        assert_eq!(
            paths(&multiple_targets),
            (1..=3)
                .map(|n| path_t(vec![
                    ("top", Predicate::NoneValue),
                    ("port", keys(&[("id", &n.to_string())])),
                ]))
                .collect::<Vec<_>>()
        );
        let CliCommand::Show {
            multiple_targets, ..
        } = analysis("show top link A1..A3", &op()).expect("partial key in a show")
        else {
            panic!("show expected");
        };
        assert_eq!(
            paths(&multiple_targets),
            (1..=3)
                .map(|n| path_t(vec![
                    ("top", Predicate::NoneValue),
                    ("link", keys(&[("src", &format!("A{n}"))])),
                ]))
                .collect::<Vec<_>>()
        );
        assert!(analysis("top link A1..A3", &cfg()).is_err());
    }

    #[test]
    fn abbreviation_no_targeted_device_written() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let ctx = position_r1(DataPath::root());
        let line = "n devices device r2 config top port 1";
        assert_eq!(
            targeted_device(line, &ctx).expect("device"),
            Some(DeviceId::new("r2").expect("id"))
        );
        assert_eq!(
            parse_line(line, &ctx, schema(), Some(schema())).expect("deletion"),
            CliCommand::Delete {
                target: NorthboundTarget::Device {
                    id: DeviceId::new("r2").expect("id"),
                    path: path_t(vec![
                        ("top", Predicate::NoneValue),
                        ("port", keys(&[("id", "1")])),
                    ]),
                }
            }
        );
    }

    #[test]
    fn show_rejects_no_same_followed_by_words() {
        // exigence: NSO-CLI-AFFICHAGE-04
        for line in ["show no port 1", "show no top port 1"] {
            let e = analysis(line, &op()).expect_err(line);
            assert_eq!(e.message, "built-in command not allowed in a show target");
            assert_eq!(e.position, 5);
        }
    }

    #[test]
    fn prefix_written_wins_over_position_for_completion() {
        // exigence: NSO-CLI-COMPLETION-01
        let ctx = position_r1(path_t(vec![("top", Predicate::NoneValue)]));
        let props = complete_now("devices device r2 config ", &ctx, schema(), Some(schema()));
        let names = props.iter().map(|p| p.text.as_str()).collect::<Vec<_>>();
        assert_eq!(names, ["top", "zone"]);
    }

    #[test]
    fn header_device_only_with_provided_schema() {
        // exigence: NSO-CLI-PIPE-03
        let e = parse_line("devices device r2 config", &cfg(), schema(), Some(schema()))
            .expect_err("missing path");
        assert_ne!(e.message, "device schema required");
        assert_eq!(e.message, "unknown command");
        assert_eq!(e.expected_all, ["top", "zone"]);
    }

    #[test]
    fn range_rejects_bounds_too_long_quickly() {
        // exigence: NSO-CLI-INTERVALLE-04
        let start = std::time::Instant::now();
        let line = format!("top port {}1..100000", "0".repeat(500_000));
        let e = analysis(&line, &cfg()).expect_err("bound too long");
        assert_eq!(e.message, "range bound too long");
        let line = format!("top port {}1..3", "0".repeat(500_000));
        assert!(analysis(&line, &cfg()).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn range_rejects_product_count_times_width_too_large() {
        // exigence: NSO-CLI-INTERVALLE-04
        let line = format!("top port {}1..100000", "0".repeat(59));
        let e = analysis(&line, &cfg()).expect_err("too large");
        assert_eq!(e.message, "range too large");
        assert!(analysis("top port 1..100000", &cfg()).is_ok());
    }

    #[test]
    fn show_device_written_after_show() {
        // exigence: NSO-CLI-AFFICHAGE-04
        for line in [
            "show devices device r2 config top port 1",
            "show running-config devices device r2 config top port 1",
        ] {
            assert_eq!(
                targeted_device(line, &op()).expect("device"),
                Some(DeviceId::new("r2").expect("id")),
                "{line}"
            );
            let CliCommand::Show {
                target: Some(target),
                ..
            } = parse_line(line, &op(), schema(), Some(schema())).expect(line)
            else {
                panic!("show target expected");
            };
            assert_eq!(
                target,
                NorthboundTarget::Device {
                    id: DeviceId::new("r2").expect("id"),
                    path: path_t(vec![
                        ("top", Predicate::NoneValue),
                        ("port", keys(&[("id", "1")])),
                    ]),
                }
            );
        }
    }

    #[test]
    fn no_before_action_is_refused() {
        // exigence: NSO-CLI-COMMANDE-10
        assert!(analysis("no top restart", &cfg()).is_err());
    }

    #[test]
    fn commit_queue_modes_are_accepted() {
        // The project contract supports asynchronous, synchronous, and bypass dispatch.
        for command in [
            "commit commit-queue async",
            "commit commit-queue sync",
            "commit commit-queue sync 5",
            "commit commit-queue bypass",
            "commit commit-queue async error-option continue-on-error",
            "commit commit-queue async error-option rollback-on-error",
            "commit commit-queue async error-option stop-on-error",
        ] {
            assert!(analysis(command, &cfg()).is_ok(), "{command}");
        }
    }

    #[test]
    fn do_realigns_positions_and_keeps_raw_length() {
        // exigence: NSO-CLI-MODE-07
        let line = "d show top unknown";
        let e = analysis(line, &cfg()).expect_err("unknown node after do");
        assert_eq!(e.position, line.find("unknown").expect("position"));
        let token = lex(r"d\o").expect("escaped token").remove(0);
        assert_eq!(token.text, "do");
        assert_eq!(token.raw_len, 3);
    }

    #[test]
    fn abbreviation_ambiguous_command_with_yang_root() {
        // exigence: NSO-CLI-COMPLETION-01
        let e = analysis("t", &cfg()).expect_err("ambiguous prefix");
        assert_eq!(e.message, "ambiguous prefix");
        assert!(e.expected_all.iter().any(|x| x == "top"));
    }

    #[test]
    fn regex_filter_accepts_escapes_empty_groups_and_non_greedy() {
        // exigence: NSO-CLI-PIPE-08
        for expression in [r"c\+\+", "a+?", "()", "x[(]"] {
            assert!(
                analysis(&format!("show | include {expression}"), &op()).is_ok(),
                "{expression}"
            );
        }
        assert!(analysis(r"show | include \8", &op()).is_err());
        assert!(analysis(r"show | include \9", &op()).is_err());
    }

    #[test]
    fn filter_count_only_and_incomplete_device_header_refused() {
        // exigence: NSO-CLI-PIPE-03
        assert!(analysis("| count", &op()).is_err());
        let error = targeted_device("devices device r2 config", &op()).expect("device");
        assert_eq!(error, Some(DeviceId::new("r2").expect("id")));
        assert!(analysis("devices device r2 config", &cfg()).is_err());
    }

    #[test]
    fn range_on_second_key_keeps_first() {
        // exigence: NSO-CLI-INTERVALLE-02
        let c = analysis("top link A 1..3 cost 5", &cfg()).expect("range");
        let CliCommand::MultipleTargets { targets, value, .. } = c else {
            panic!("multiple targets expected");
        };
        assert_eq!(targets.len(), 3);
        assert!(
            targets
                .iter()
                .all(|c| c.path().to_string().contains("src='A'"))
        );
        assert!(
            targets
                .iter()
                .any(|c| c.path().to_string().contains("dst='2'"))
        );
        assert_eq!(value.as_deref(), Some("5"));
    }

    #[test]
    fn show_key_cited_preserves_punctuation_and_offset() {
        // exigence: NSO-CLI-ECHAPPEMENT-01
        let line = "show top link \"A..B,|!\" C";
        let c = analysis(line, &op()).expect("quoted key");
        let CliCommand::Show {
            target: Some(target),
            ..
        } = c
        else {
            panic!("show target expected");
        };
        let path = target.path().to_string();
        assert!(path.contains("A..B,|!"), "{path}");
        let e = analysis("show top unknown", &op()).expect_err("missing node");
        assert_eq!(e.position, 9);
        let filters = "show | count | include";
        let e = analysis(filters, &op()).expect_err("filter text missing");
        assert_eq!(e.position, filters.find("include").expect("filter word"));
    }

    #[test]
    fn range_keeps_leading_zeros_and_positive_confirmation() {
        // exigence: NSO-CLI-INTERVALLE-01
        let c = analysis("top link A a01..a05 cost 5", &cfg()).expect("range");
        let CliCommand::MultipleTargets { targets, .. } = c else {
            panic!("multiple targets expected");
        };
        assert!(
            targets
                .iter()
                .any(|c| c.path().to_string().contains("dst='a01'"))
        );
        assert!(
            targets
                .iter()
                .any(|c| c.path().to_string().contains("dst='a05'"))
        );
        assert!(analysis("commit confirmed 0", &cfg()).is_err());
    }

    #[test]
    fn value_canonized_present_on_multiple_targets() {
        // exigence: NSO-CLI-INTERVALLE-05
        let c = analysis("top port 1..3 mtu 01400", &cfg()).expect("range");
        let CliCommand::MultipleTargets { targets, value, .. } = c else {
            panic!("multiple targets expected");
        };
        assert_eq!(targets.len(), 3);
        assert!(
            targets
                .iter()
                .any(|c| c.path().to_string().contains("id='2'"))
        );
        assert_eq!(value.as_deref(), Some("1400"));
    }

    #[test]
    fn invalid_key_and_leaf_list_are_valid() {
        // exigence: NSO-CLI-CONFIG-01
        assert!(analysis("top port nope mtu 1", &cfg()).is_err());
        let c = analysis("top nums [ 001 2 003 ]", &cfg()).expect("leaf-list");
        let CliCommand::Define { target, .. } = c else {
            panic!("assignment expected");
        };
        assert!(target.path().to_string().contains("1 2 3"));
        assert!(analysis("top nums [1 2", &cfg()).is_err());
    }

    #[test]
    fn checks_and_octal_escapes_refused() {
        // exigence: NSO-CLI-ECHAPPEMENT-04
        assert!(analysis("top comment abc\u{0001}def", &cfg()).is_err());
        assert!(analysis("show | include \"x\u{0001}y\"", &op()).is_err());
        let c = analysis("top comment \\888", &cfg()).expect("literal escape");
        let CliCommand::Define { value, .. } = c else {
            panic!("assignment expected");
        };
        assert_eq!(value.as_deref(), Some("888"));
        assert!(analysis("top comment \\", &cfg()).is_err());
    }

    #[test]
    fn show_range_and_list_without_key_keep_targets() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let c = analysis("show top port 1..3", &op()).expect("show range");
        let CliCommand::Show {
            multiple_targets, ..
        } = c
        else {
            panic!("show expected");
        };
        assert_eq!(multiple_targets.len(), 3);
        let c = analysis("show top port", &op()).expect("show list");
        let CliCommand::Show { target, .. } = c else {
            panic!("show expected");
        };
        assert!(
            target
                .expect("target list")
                .path()
                .to_string()
                .contains("port")
        );
    }

    #[test]
    fn action_accepts_multiple_arguments() {
        // exigence: NSO-CLI-COMMANDE-10
        let c = analysis("top restart delay 5 other 6", &op()).expect("action");
        let CliCommand::Action { arguments, .. } = c else {
            panic!("action expected");
        };
        assert_eq!(
            arguments,
            vec![("delay".into(), "5".into()), ("other".into(), "6".into())]
        );
    }

    #[test]
    fn comment_exclamation_only_at_start_of_word() {
        // exigence: NSO-CLI-ANNOTATION-01
        let c = analysis("top name abc!def", &cfg()).expect("value");
        let CliCommand::Define { value, .. } = c else {
            panic!("assignment expected");
        };
        assert_eq!(value.as_deref(), Some("abc!def"));
    }

    #[test]
    fn abbrev_integrated_and_filters_retained() {
        // exigence: NSO-CLI-MODE-07
        assert_eq!(
            analysis("sh run", &op()).expect("show"),
            analysis("show running-config", &op()).expect("show")
        );
        assert_eq!(
            analysis("comm", &cfg()).expect("commit"),
            analysis("commit", &cfg()).expect("commit")
        );
        assert_eq!(
            analysis("val", &cfg()).expect("validate"),
            CliCommand::Validate
        );
        let CliCommand::Show { filters, .. } =
            analysis("do show configuration | include x", &cfg()).expect("do show")
        else {
            panic!("show expected");
        };
        assert_eq!(filters, vec![OutputFilter::Include("x".into())]);
        assert!(analysis("top name x | include y", &cfg()).is_err());
        assert!(analysis("do show do show", &cfg()).is_err());
        assert!(analysis("", &op()).is_ok());
        assert!(analysis("commit comment a comment b", &cfg()).is_err());
    }

    #[test]
    fn show_preserves_path_and_completion_prefixes() {
        // exigence: NSO-CLI-COMPLETION-01
        let e = analysis("show top unrecognized", &op()).expect_err("invalid node");
        assert!("show top unrecognized".is_char_boundary(e.position));
        let p = complete_now("zo", &cfg(), schema(), None);
        assert!(p.iter().any(|x| x.text == "zone"));
        let p = complete_now("show conf", &op(), schema(), None);
        assert!(p.iter().any(|x| x.text == "configuration"));
        let p = complete_now("commit ", &cfg(), schema(), None);
        assert!(p.iter().any(|x| x.text == "confirmed"));
        assert!(
            complete_now("no ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.text == "top")
        );
        assert!(
            complete_now("do ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.text == "show")
        );
        assert!(
            complete_now("rollback ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.text == "configuration")
        );
        let p = complete_now("top name value ", &cfg(), schema(), None);
        assert!(p.is_empty());
        let p = complete_now("show top name \"x|y\" | in", &op(), schema(), None);
        assert_eq!(
            p.iter().map(|x| x.text.as_str()).collect::<Vec<_>>(),
            vec!["include"]
        );
    }

    #[test]
    fn completion_audit_show_configuration_and_pipes() {
        let names = |line: &str, ctx: &CliContext| -> Vec<String> {
            complete_now(line, ctx, schema(), None)
                .into_iter()
                .map(|p| p.text)
                .collect()
        };

        for ctx in [op(), cfg()] {
            let after_show_cfg = names("show configuration ", &ctx);
            for expected in ["commit", "devices", "running", "top", "zone"] {
                assert!(
                    after_show_cfg.iter().any(|w| w == expected),
                    "{ctx:?} missing {expected}: {after_show_cfg:?}"
                );
            }
            assert_eq!(names("show configuration c", &ctx), vec!["commit"]);
            assert_eq!(
                names("show configuration commit ", &ctx),
                vec!["changes", "list"]
            );
            assert_eq!(names("show configuration commit ch", &ctx), vec!["changes"]);
            assert_eq!(names("show configuration commit li", &ctx), vec!["list"]);
            assert!(
                names("show configuration commit changes ", &ctx)
                    .iter()
                    .any(|w| w == "top")
            );
            assert_eq!(
                names("show configuration commit list ", &ctx),
                vec!["<number>"]
            );
            assert_eq!(names("show commit ", &ctx), vec!["changes", "list"]);
            assert!(names("show cli ", &ctx).is_empty());
            assert_eq!(names("show history ", &ctx), vec!["<number>"]);
        }

        // Pipes and multi-word filter completions
        assert_eq!(
            names("show configuration commit changes | display ", &cfg()),
            vec!["curly-braces", "json", "keypath", "xml", "xpath"]
        );
        assert_eq!(
            names("show configuration commit changes | display cu", &cfg()),
            vec!["curly-braces"]
        );
        assert_eq!(
            names("show configuration | include ", &op()),
            vec!["-c", "<pattern>"]
        );
        assert_eq!(
            names("show configuration | include -c ", &op()),
            vec!["<lines>"]
        );
        assert_eq!(
            names("show configuration | include -c 2 ", &op()),
            vec!["<pattern>"]
        );
        assert_eq!(
            names("show configuration | exclude ", &op()),
            vec!["<pattern>"]
        );
        assert!(
            names("do show configuration | ", &cfg())
                .iter()
                .any(|w| w == "select")
        );
    }

    #[test]
    fn completion_audit_all_operational_and_configuration_commands() {
        let names = |line: &str, ctx: &CliContext| -> Vec<String> {
            complete_now(line, ctx, schema(), None)
                .into_iter()
                .map(|p| p.text)
                .collect()
        };

        // Operational root & subcommands
        let op_root = names("", &op());
        for cmd in [
            "configure",
            "devices",
            "exit",
            "help",
            "logout",
            "quit",
            "services",
            "show",
            "who",
        ] {
            assert!(op_root.iter().any(|w| w == cmd), "op root missing {cmd}");
        }
        assert_eq!(names("logout ", &op()), vec!["session"]);
        assert_eq!(names("logout session ", &op()), vec!["<session-id>"]);
        let show_sub = names("show ", &op());
        for word in [
            "candidate",
            "cli",
            "commit",
            "configuration",
            "devices",
            "full-configuration",
            "history",
            "packages",
            "running-config",
            "top",
        ] {
            assert!(show_sub.iter().any(|w| w == word), "show missing {word}");
        }

        // Configuration root & subcommands
        let cfg_root = names("", &cfg());
        for cmd in [
            "abort", "commit", "copy", "delete", "devices", "do", "end", "exit", "help", "insert",
            "load", "logout", "move", "no", "rename", "revert", "rollback", "show", "top", "up",
            "validate", "who",
        ] {
            assert!(cfg_root.iter().any(|w| w == cmd), "cfg root missing {cmd}");
        }

        // `load merge|replace terminal`
        assert_eq!(names("load ", &cfg()), vec!["merge", "replace"]);
        assert_eq!(names("load merge ", &cfg()), vec!["terminal"]);
        assert_eq!(names("load replace ", &cfg()), vec!["terminal"]);
        assert!(names("load merge terminal ", &cfg()).is_empty());

        // `commit` multi-option completion
        assert_eq!(
            names("commit ", &cfg()),
            vec![
                "and-quit",
                "check",
                "comment",
                "confirmed",
                "dry-run",
                "label"
            ]
        );
        assert_eq!(
            names("commit dry-run ", &cfg()),
            vec!["comment", "confirmed", "label", "outformat"]
        );
        assert_eq!(
            names("commit confirmed ", &cfg()),
            vec!["<seconds>", "comment", "dry-run", "label"]
        );
        assert_eq!(
            names("commit confirmed 60 ", &cfg()),
            vec!["comment", "dry-run", "label"]
        );
        assert_eq!(names("commit comment ", &cfg()), vec!["<comment>"]);
        assert_eq!(
            names("commit comment note ", &cfg()),
            vec!["confirmed", "dry-run", "label"]
        );
        assert_eq!(names("commit label ", &cfg()), vec!["<label>"]);
        assert_eq!(
            names("commit label v1 ", &cfg()),
            vec!["comment", "confirmed", "dry-run"]
        );
        assert!(names("commit check ", &cfg()).is_empty());
        assert!(names("commit and-quit ", &cfg()).is_empty());

        // `rollback configuration <n>` and `rollback configuration id <commit-id>`
        assert_eq!(names("rollback ", &cfg()), vec!["configuration"]);
        assert_eq!(
            names("rollback configuration ", &cfg()),
            vec!["<rollback-index>", "id"]
        );
        assert_eq!(
            names("rollback configuration id ", &cfg()),
            vec!["<commit-id>"]
        );

        // `do ...`
        assert_eq!(
            names("do show configuration commit ", &cfg()),
            vec!["changes", "list"]
        );

        // `delete`, `revert`, `copy`, `rename`, `insert`, `move`, `no`
        for verb in ["delete", "revert", "copy", "rename", "insert", "move", "no"] {
            assert!(
                names(&format!("{verb} "), &cfg())
                    .iter()
                    .any(|w| w == "top"),
                "{verb} should complete YANG paths"
            );
        }
        assert!(
            names("no ", &cfg()).iter().any(|w| w == "devices"),
            "no should propose devices"
        );
        assert!(
            names("insert top port 1 ", &cfg())
                .iter()
                .any(|w| w == "first")
        );
        assert!(
            names("move top port 1 ", &cfg())
                .iter()
                .any(|w| w == "last")
        );
        assert!(
            names("copy top port 1 ", &cfg())
                .iter()
                .any(|w| w == "<destination-key>")
        );

        // Submode completion uses positioned children
        let mut submode = cfg();
        submode.position = Some(NorthboundTarget::Server(path_t(vec![(
            "top",
            Predicate::NoneValue,
        )])));
        assert!(names("", &submode).iter().any(|w| w == "name"));
        assert!(!names("", &submode).iter().any(|w| w == "zone"));
    }

    #[test]
    fn show_devices_device_config_parses_as_device_root_target() {
        let r1 = DeviceId::new("r1").expect("device id");
        let expected = NorthboundTarget::Device {
            id: r1,
            path: DataPath::root(),
        };
        for (line, ctx, expected_source) in [
            ("show devices device r1 config", op(), SourceShow::Running),
            (
                "show running-config devices device r1 config",
                op(),
                SourceShow::Running,
            ),
            (
                "show configuration devices device r1 config",
                op(),
                SourceShow::Running,
            ),
            (
                "show configuration devices device r1 config",
                cfg(),
                SourceShow::Candidate,
            ),
            (
                "show full-configuration devices device r1 config",
                cfg(),
                SourceShow::Candidate,
            ),
            (
                "show configuration commit changes devices device r1 config",
                cfg(),
                SourceShow::Differences,
            ),
            (
                "do show devices device r1 config",
                cfg(),
                SourceShow::Running,
            ),
        ] {
            let parsed =
                parse_line(line, &ctx, schema(), Some(schema())).expect("device root show parses");
            let CliCommand::Show {
                source,
                target: Some(target),
                ..
            } = parsed
            else {
                panic!("{line}: expected Show with device root target, got {parsed:?}");
            };
            assert_eq!(source, expected_source, "{line}");
            assert_eq!(target, expected, "{line}");
        }
    }

    #[test]
    fn parses_head_tail_begin_until_and_linnum_output_filters() {
        let (_, filters) =
            split_pipe("show configuration | begin bgp | until eof | head 10 | tail 5 | linnum")
                .expect("valid chained pipes");
        assert_eq!(
            filters,
            vec![
                OutputFilter::Begin("bgp".to_owned()),
                OutputFilter::Until("eof".to_owned()),
                OutputFilter::Head(10),
                OutputFilter::Tail(5),
                OutputFilter::Linnum,
            ]
        );
        assert!(split_pipe("show configuration | head 0").is_err());
        assert!(split_pipe("show configuration | head 100001").is_err());
        assert!(split_pipe("show configuration | head").is_err());
        assert!(split_pipe("show configuration | tail 0").is_err());
        assert!(split_pipe("show configuration | tail 100001").is_err());
        assert!(split_pipe("show configuration | tail").is_err());
        assert!(split_pipe("show configuration | begin").is_err());
        assert!(split_pipe("show configuration | until").is_err());
        assert!(split_pipe("show configuration | linnum extra").is_err());
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn measure_synthetic_schema_completion_50k() {
        // exigence: NSO-CLI-COMPLETION-01
        let mut yang =
            String::from("module perf { namespace \"urn:perf\"; prefix p; container root {");
        for index in 0..50_000 {
            yang.push_str(&format!("leaf n{index} {{ type string; }}"));
        }
        yang.push_str("} }");
        let schema = ContextBuilder::new()
            .add_module_text(&yang, FormatSource::Yang)
            .and_then(ContextBuilder::compile)
            .expect("synthetic schema");
        let ctx = cfg();
        for run in 1..=2 {
            let start = std::time::Instant::now();
            let suggestions = complete_now("root ", &ctx, &schema, None);
            let elapsed = start.elapsed();
            assert_eq!(suggestions.len(), 50_000);
            eprintln!("completion_50k_run_{run}: {elapsed:?}");
        }
    }
}
