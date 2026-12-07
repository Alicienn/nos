//! Lines of the CLI that manage devices: `devices device <id> address|port|profile|identifiers`,
//! `no devices device <id>`, `devices device <id> ssh fetch-host-keys|sync-from|check-sync|compare-config`.
//!
//! Pure parsing, no network: [`parse`] returns `None` if the line is not of this
//! family (it then follows the usual session path, for example `devices device r1 config ...`).
//!
//! Identifiers are **names** of environment variables; a value that does
//! not have the form of a variable name is refused **without being
//! repeated** (BRIEF-SEC-1) and the line does not enter the history ([`line_sensitive`]).

use super::analysis::{ModeCli, Proposal, ProposalKind};
use crate::tls::{DeviceRequest, DeviceSummary, NorthDeviceRecord};
use nos_store::engine::DeviceId;

/// Secret leaf requested for non-echoed interactive prompt under `devices authgroups`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthgroupSecretKind {
    /// `remote-password` (single-line masked prompt).
    RemotePassword,
    /// `ssh-private-key` (multi-line masked PEM prompt).
    SshPrivateKey,
}

/// Sentinel stored in [`NorthDeviceRecord::identifiers`] when `devices device <id> authgroup <ag>`
/// is staged in [`Waiting`].
pub const AUTHGROUP_IDENTIFIERS_SENTINEL: &str = "\u{1f}AUTHGROUP";

/// A recognized line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceLine {
    /// A field to hold pending until `commit`.
    Field {
        /// Device.
        id: DeviceId,
        /// The field.
        field: DeviceField,
    },
    /// `no devices device <id>`: removal pending until `commit`.
    Removal(DeviceId),
    /// An immediate action (host keys, sync-from, check-sync, compare-config).
    Action(DeviceRequest),
    /// `devices device <id> ssh fetch-host-keys replace`: immediate host-key probe allowing
    /// explicit rotation of an already-pinned fingerprint.
    FetchHostKeysReplace(DeviceId),
    /// `devices fetch-ssh-host-keys [replace]`: immediate fleet-wide SSH host-key probe.
    FetchAllHostKeys {
        /// Allow rotating already-pinned host keys.
        replace: bool,
    },
    /// `devices authgroups group <name> (default-map | umap <local>) remote-name <user>`:
    /// staged into candidate until `commit`.
    AuthgroupRemoteName {
        /// Authgroup name.
        group: String,
        /// Optional local operator username for `umap`.
        umap_user: Option<String>,
        /// Southbound SSH/NETCONF username.
        remote_name: String,
    },
    /// `devices authgroups group <name> (default-map | umap <local>) (remote-password | ssh-private-key)`:
    /// enters a non-echoed interactive secret prompt, then stages into candidate until `commit`.
    AuthgroupSecretPrompt {
        /// Authgroup name.
        group: String,
        /// Optional local operator username for `umap`.
        umap_user: Option<String>,
        /// Secret field to prompt for.
        kind: AuthgroupSecretKind,
    },
    /// `no devices authgroups group <name>`: stages authgroup deletion into candidate until `commit`.
    AuthgroupDelete {
        /// Authgroup name.
        group: String,
    },
    /// Immediate migration of the selected devices, or every declared device when empty.
    BulkMigrate {
        /// Selected device identifiers; empty means all declared devices.
        devices: Vec<DeviceId>,
        /// Loaded destination NETCONF NED identity.
        new_ned_id: String,
        /// Analyze without committing.
        dry_run: bool,
        /// Convert only the local copy.
        no_networking: bool,
        /// Show full service instance names.
        verbose: bool,
    },
    /// The deep form (`check-sync deep`, `compare-config deep`) of a check action: the devices below
    /// a lower node are read again.
    ActionDeep(DeviceRequest),
    /// `devices device <id> generate-profile <profile-name>`: reads the device and writes a
    /// proposed declarative profile on the server (immediate, needs the write right).
    GenerateProfile {
        /// Device to read.
        id: DeviceId,
        /// Name of the profile to write (`[a-z0-9][a-z0-9-]*`, 63 characters at most).
        name: String,
    },
}

/// A field of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceField {
    /// `address`.
    Address(String),
    /// `port`.
    Port(u16),
    /// `profile`.
    Profile(String),
    /// `identifiers <variable user> <variable word de password>`.
    Credentials(String, String),
    /// `authgroup <name>`.
    Authgroup(String),
    /// `device-type netconf ned-id <identity>`.
    NedId(String),
}

/// True if `name` is a valid authgroup identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,62}`).
pub fn valid_authgroup_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.first().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
        && bytes.len() <= 63
}

/// True if `name` is a profile name: `[a-z0-9][a-z0-9-]*`, 63 characters at most.
pub fn valid_profile_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes.len() <= 63
}

/// True if `name` is an environment variable name: `[A-Za-z_][A-Za-z0-9_]*`, 64 characters at most.
pub fn valid_variable_name(name: &str) -> bool {
    let mut it = name.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 64
}

fn words(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

const NED_ID_PROFILE_MARKER: &str = "\u{1f}NEDID:";

fn split_ned_id_profile(value: &str) -> Option<(&str, &str)> {
    let value = value.strip_prefix(NED_ID_PROFILE_MARKER)?;
    value.split_once("\u{1f}PROFILE:")
}

fn with_ned_id(previous: Option<String>, ned_id: String) -> String {
    let profile = match previous.as_deref().and_then(split_ned_id_profile) {
        Some((_, profile)) => profile.to_owned(),
        None => previous.unwrap_or_default(),
    };
    format!("{NED_ID_PROFILE_MARKER}{ned_id}\u{1f}PROFILE:{profile}")
}

fn with_profile(previous: Option<String>, profile: String) -> String {
    match previous.as_deref().and_then(split_ned_id_profile) {
        Some((ned_id, _)) => {
            format!("{NED_ID_PROFILE_MARKER}{ned_id}\u{1f}PROFILE:{profile}")
        }
        None => profile,
    }
}

/// Proposes the devices, fields and actions of the `devices device` family.
/// `None` means the line must be handled by the usual completer.
pub fn completer_equipements(
    line_before_cursor: &str,
    mode: ModeCli,
    names: &[DeviceId],
    permitted_writing: bool,
) -> Option<Vec<Proposal>> {
    completer_equipements_with_ned_ids(line_before_cursor, mode, names, &[], permitted_writing)
}

/// Proposes device commands and the loaded NETCONF NED identities.
pub fn completer_equipements_with_ned_ids(
    line_before_cursor: &str,
    mode: ModeCli,
    names: &[DeviceId],
    ned_ids: &[String],
    permitted_writing: bool,
) -> Option<Vec<Proposal>> {
    let tokens = words(line_before_cursor);
    let ends_with_space = line_before_cursor
        .chars()
        .last()
        .is_some_and(char::is_whitespace);
    let is = |index: usize, word: &str| {
        tokens
            .get(index)
            .is_some_and(|token| token.eq_ignore_ascii_case(word))
    };
    let simple = |words: &[&str], path_prefix: &str| {
        words
            .iter()
            .filter(|word| word.starts_with(path_prefix))
            .map(|word| Proposal {
                text: (*word).to_owned(),
                help: None,
                kind: ProposalKind::Command,
            })
            .collect::<Vec<_>>()
    };
    // `show devices <list>`, `show [configuration|running-config|full-configuration|candidate] devices ...`,
    // also after `do` in configuration mode. The word `devices` itself is completed by the generic
    // completer (it is one of the `show` choices).
    let show_at = usize::from(is(0, "do") && mode == ModeCli::Configuration);
    if is(show_at, "show") {
        let mut cursor = show_at + 1;
        let mut had_source = false;
        while let Some(word) = tokens.get(cursor) {
            if [
                "configuration",
                "running-config",
                "full-configuration",
                "candidate",
                "running",
            ]
            .iter()
            .any(|source| word.eq_ignore_ascii_case(source))
            {
                had_source = true;
                cursor += 1;
            } else {
                break;
            }
        }
        if tokens
            .get(cursor)
            .is_some_and(|w| w.eq_ignore_ascii_case("commit"))
            && tokens
                .get(cursor + 1)
                .is_some_and(|w| w.eq_ignore_ascii_case("changes"))
        {
            had_source = true;
            cursor += 2;
        }
        if !is(cursor, "devices") || (tokens.len() == cursor + 1 && !ends_with_space) {
            return None;
        }
        let path_prefix = if ends_with_space {
            ""
        } else {
            tokens.last().copied().unwrap_or("")
        };
        let typed = tokens.len() - cursor - 1 - usize::from(!ends_with_space);
        if typed == 0 {
            if had_source {
                return Some(simple(&["device"], path_prefix));
            }
            let show_words = if !path_prefix.is_empty()
                && "device".starts_with(path_prefix.to_ascii_lowercase().as_str())
            {
                &["list", "device"][..]
            } else if !path_prefix.is_empty()
                && "authgroups".starts_with(path_prefix.to_ascii_lowercase().as_str())
            {
                &["authgroups"][..]
            } else {
                &["list"][..]
            };
            return Some(simple(show_words, path_prefix));
        }
        if is(cursor + 1, "authgroups") {
            if typed == 1 {
                return Some(simple(&["group"], path_prefix));
            }
            return Some(Vec::new());
        }
        if typed == 1 && is(cursor + 1, "device") {
            let prefix = if ends_with_space {
                ""
            } else {
                tokens.last().copied().unwrap_or("")
            };
            return Some(
                names
                    .iter()
                    .map(ToString::to_string)
                    .filter(|name| name.starts_with(prefix))
                    .map(|text| Proposal {
                        text,
                        help: None,
                        kind: ProposalKind::Node,
                    })
                    .collect(),
            );
        }
        if is(cursor + 1, "device") && tokens.len() >= cursor + 3 {
            if typed == 2 {
                return Some(simple(&["config"], path_prefix));
            }
            if is(cursor + 3, "config") {
                return None;
            }
        }
        return Some(Vec::new());
    }
    let start = usize::from(is(0, "no"));
    if !is(start, "devices") {
        return None;
    }
    if tokens.len() == start + 1 && !ends_with_space {
        // `devices` still being typed: the generic completer proposes the root words.
        return None;
    }
    if start == 1 && mode != ModeCli::Configuration {
        return Some(Vec::new());
    }
    if tokens.len() == start + 1 {
        return Some(simple(&["device"], ""));
    }
    if tokens.len() == start + 2 && !ends_with_space {
        let partial = tokens[start + 1];
        let lower_partial = partial.to_ascii_lowercase();
        if mode == ModeCli::Configuration
            && permitted_writing
            && "authgroups".starts_with(lower_partial.as_str())
        {
            return Some(simple(&["authgroups"], partial));
        }
        if start == 0
            && permitted_writing
            && "fetch-ssh-host-keys".starts_with(lower_partial.as_str())
        {
            return Some(simple(&["fetch-ssh-host-keys"], partial));
        }
        return Some(simple(&["device"], partial));
    }
    if start == 0 && is(start + 1, "fetch-ssh-host-keys") {
        if !permitted_writing {
            return Some(Vec::new());
        }
        if tokens.len() == start + 3 && !ends_with_space {
            return Some(simple(&["replace"], tokens[start + 2]));
        }
        return Some(Vec::new());
    }
    if is(start + 1, "authgroups") {
        if mode != ModeCli::Configuration || !permitted_writing {
            return Some(Vec::new());
        }
        let rest = &tokens[start + 2..];
        let hint = |text: &str, help: &str| {
            vec![Proposal {
                text: text.to_owned(),
                help: Some(help.to_owned()),
                kind: ProposalKind::DataValue,
            }]
        };
        return Some(match (rest.len(), ends_with_space) {
            (0, true) => simple(&["group"], ""),
            (1, false) => simple(&["group"], rest[0]),
            (1, true) if rest[0].eq_ignore_ascii_case("group") => {
                hint("<group-name>", "Authgroup name")
            }
            (2, true) if start == 0 && rest[0].eq_ignore_ascii_case("group") => {
                simple(&["default-map", "umap"], "")
            }
            (3, false) if start == 0 && rest[0].eq_ignore_ascii_case("group") => {
                simple(&["default-map", "umap"], rest[2])
            }
            (3, true)
                if start == 0
                    && rest[0].eq_ignore_ascii_case("group")
                    && rest[2].eq_ignore_ascii_case("default-map") =>
            {
                simple(&["remote-name", "remote-password", "ssh-private-key"], "")
            }
            (4, false)
                if start == 0
                    && rest[0].eq_ignore_ascii_case("group")
                    && rest[2].eq_ignore_ascii_case("default-map") =>
            {
                simple(
                    &["remote-name", "remote-password", "ssh-private-key"],
                    rest[3],
                )
            }
            (4, true)
                if start == 0
                    && rest[0].eq_ignore_ascii_case("group")
                    && rest[2].eq_ignore_ascii_case("default-map")
                    && rest[3].eq_ignore_ascii_case("remote-name") =>
            {
                hint("<remote-user>", "Southbound SSH/NETCONF username")
            }
            (3, true)
                if start == 0
                    && rest[0].eq_ignore_ascii_case("group")
                    && rest[2].eq_ignore_ascii_case("umap") =>
            {
                hint("<local-user>", "Northbound operator username")
            }
            (4, true)
                if start == 0
                    && rest[0].eq_ignore_ascii_case("group")
                    && rest[2].eq_ignore_ascii_case("umap") =>
            {
                simple(&["remote-name", "remote-password", "ssh-private-key"], "")
            }
            (5, false)
                if start == 0
                    && rest[0].eq_ignore_ascii_case("group")
                    && rest[2].eq_ignore_ascii_case("umap") =>
            {
                simple(
                    &["remote-name", "remote-password", "ssh-private-key"],
                    rest[4],
                )
            }
            (5, true)
                if start == 0
                    && rest[0].eq_ignore_ascii_case("group")
                    && rest[2].eq_ignore_ascii_case("umap")
                    && rest[4].eq_ignore_ascii_case("remote-name") =>
            {
                hint("<remote-user>", "Southbound SSH/NETCONF username")
            }
            _ => Vec::new(),
        });
    }
    if !is(start + 1, "device") {
        return Some(Vec::new());
    }
    let termine_espace = ends_with_space;
    let remains = &tokens[start + 2..];
    let complete = |words: &[&str], path_prefix: &str, kind| {
        words
            .iter()
            .filter(|word| word.starts_with(path_prefix))
            .map(|word| Proposal {
                text: (*word).to_owned(),
                help: None,
                kind,
            })
            .collect::<Vec<_>>()
    };
    if remains.is_empty() || (remains.len() == 1 && !termine_espace) {
        let path_prefix = if termine_espace {
            ""
        } else {
            remains.first().copied().unwrap_or("")
        };
        return Some(
            names
                .iter()
                .map(ToString::to_string)
                .filter(|name| name.starts_with(path_prefix))
                .map(|text| Proposal {
                    text,
                    help: None,
                    kind: ProposalKind::Node,
                })
                .collect(),
        );
    }
    let sequence = &remains[1..];
    if sequence.is_empty() || (sequence.len() == 1 && !termine_espace) {
        let path_prefix = if termine_espace {
            ""
        } else {
            sequence.first().copied().unwrap_or("")
        };
        if start == 1 {
            return Some(complete(&["config"], path_prefix, ProposalKind::Command));
        }
        let mut proposals = Vec::new();
        if mode == ModeCli::Configuration {
            if permitted_writing {
                proposals.extend(complete(
                    &[
                        "address",
                        "port",
                        "profile",
                        "authgroup",
                        "credentials",
                        "device-type",
                    ],
                    path_prefix,
                    ProposalKind::Node,
                ));
            }
            proposals.extend(complete(&["config"], path_prefix, ProposalKind::Command));
        }
        let mut actions = vec!["check-sync", "compare-config"];
        if permitted_writing {
            actions.extend([
                "ssh",
                "sync-from",
                "load-models",
                "generate-profile",
                "migrate",
            ]);
        }
        proposals.extend(complete(&actions, path_prefix, ProposalKind::Command));
        return Some(proposals);
    }
    if sequence[0].eq_ignore_ascii_case("config") {
        return None;
    }
    if start == 1 {
        return Some(Vec::new());
    }
    if sequence[0].eq_ignore_ascii_case("check-sync")
        || sequence[0].eq_ignore_ascii_case("compare-config")
    {
        return Some(if sequence.len() == 1 && termine_espace {
            complete(&["deep"], "", ProposalKind::Command)
        } else if sequence.len() == 2 && !termine_espace {
            complete(&["deep"], sequence[1], ProposalKind::Command)
        } else {
            Vec::new()
        });
    }
    if sequence[0].eq_ignore_ascii_case("ssh") {
        if !permitted_writing {
            return Some(Vec::new());
        }
        return Some(if sequence.len() == 1 && termine_espace {
            complete(&["fetch-host-keys"], "", ProposalKind::Command)
        } else if sequence.len() == 2 && !termine_espace {
            complete(&["fetch-host-keys"], sequence[1], ProposalKind::Command)
        } else if sequence.len() == 3
            && !termine_espace
            && sequence[1].eq_ignore_ascii_case("fetch-host-keys")
        {
            complete(&["replace"], sequence[2], ProposalKind::Command)
        } else {
            Vec::new()
        });
    }
    if sequence[0].eq_ignore_ascii_case("device-type") {
        let path = &sequence[1..];
        let hint = |word: &str, prefix: &str| {
            if word.starts_with(prefix.to_ascii_lowercase().as_str()) {
                vec![Proposal {
                    text: word.to_owned(),
                    help: None,
                    kind: ProposalKind::Node,
                }]
            } else {
                Vec::new()
            }
        };
        return Some(match (path.len(), termine_espace) {
            (0, true) => hint("netconf", ""),
            (1, false) => hint("netconf", path[0]),
            (1, true) if path[0].eq_ignore_ascii_case("netconf") => hint("ned-id", ""),
            (2, false) if path[0].eq_ignore_ascii_case("netconf") => hint("ned-id", path[1]),
            (2, true)
                if path[0].eq_ignore_ascii_case("netconf")
                    && path[1].eq_ignore_ascii_case("ned-id") =>
            {
                ned_ids
                    .iter()
                    .map(|text| Proposal {
                        text: text.clone(),
                        help: Some("Loaded NETCONF NED identity".to_owned()),
                        kind: ProposalKind::DataValue,
                    })
                    .collect()
            }
            (3, false)
                if path[0].eq_ignore_ascii_case("netconf")
                    && path[1].eq_ignore_ascii_case("ned-id") =>
            {
                let prefix = path[2];
                ned_ids
                    .iter()
                    .filter(|identity| identity.starts_with(prefix))
                    .map(|text| Proposal {
                        text: text.clone(),
                        help: Some("Loaded NETCONF NED identity".to_owned()),
                        kind: ProposalKind::DataValue,
                    })
                    .collect()
            }
            _ => Vec::new(),
        });
    }
    let placeholder = |text: &str, help: &str| {
        vec![Proposal {
            text: text.to_owned(),
            help: Some(help.to_owned()),
            kind: ProposalKind::DataValue,
        }]
    };
    if sequence[0].eq_ignore_ascii_case("address") && sequence.len() == 1 && termine_espace {
        return Some(placeholder("<address>", "Device hostname or IP address"));
    }
    if sequence[0].eq_ignore_ascii_case("port") && sequence.len() == 1 && termine_espace {
        return Some(placeholder("<1-65535>", "NETCONF SSH port"));
    }
    if sequence[0].eq_ignore_ascii_case("profile") && sequence.len() == 1 && termine_espace {
        return Some(placeholder("<profile>", "Device profile name"));
    }
    if sequence[0].eq_ignore_ascii_case("authgroup") && sequence.len() == 1 && termine_espace {
        return Some(placeholder("<authgroup>", "Southbound authgroup name"));
    }
    if sequence[0].eq_ignore_ascii_case("credentials") {
        if sequence.len() == 1 && termine_espace {
            return Some(placeholder(
                "<USER_VARIABLE>",
                "Environment variable holding the username",
            ));
        }
        if sequence.len() == 2 && termine_espace {
            return Some(placeholder(
                "<PASSWORD_VARIABLE>",
                "Environment variable holding the password",
            ));
        }
    }
    if sequence[0].eq_ignore_ascii_case("generate-profile") && sequence.len() == 1 && termine_espace
    {
        return Some(placeholder("<profile-name>", "Profile name to generate"));
    }
    Some(Vec::new())
}

/// True for a `... identifiers ...` line where an argument does not have the form of a variable name,
/// or an inline secret passed after `devices authgroups ... (remote-password | ssh-private-key)`:
/// it may contain a secret and must enter neither the history nor a response.
pub fn line_sensitive(line: &str) -> bool {
    let m = words(line);
    let start = if m.first().is_some_and(|x| x.eq_ignore_ascii_case("no")) {
        1
    } else {
        0
    };
    let bad_credentials = m.len() > start + 3
        && m[start].eq_ignore_ascii_case("devices")
        && m[start + 1].eq_ignore_ascii_case("device")
        && m[start + 3].eq_ignore_ascii_case("credentials")
        && m[start + 4..].iter().any(|a| !valid_variable_name(a));
    if bad_credentials {
        return true;
    }
    if m.len() > start + 2
        && m[start].eq_ignore_ascii_case("devices")
        && m[start + 1].eq_ignore_ascii_case("authgroups")
    {
        for (idx, word) in m[start + 2..].iter().enumerate() {
            if (word.eq_ignore_ascii_case("remote-password")
                || word.eq_ignore_ascii_case("remote-secondary-password")
                || word.eq_ignore_ascii_case("ssh-private-key")
                || word.eq_ignore_ascii_case("private-key")
                || word.eq_ignore_ascii_case("passphrase"))
                && start + 2 + idx + 1 < m.len()
            {
                return true;
            }
        }
    }
    false
}

/// True for `show devices list` and its short form `show devices` (also after `do` in configuration
/// mode), words compared without case.
///
/// ```
/// use nos_north::cli_interactive::devices::is_list_line;
///
/// assert!(is_list_line("show devices list"));
/// assert!(is_list_line("do show devices list"));
/// assert!(is_list_line("show devices"));
/// assert!(!is_list_line("show devices device r1 config"));
/// ```
pub fn is_list_line(line: &str) -> bool {
    let m = words(line);
    let m = match m.split_first() {
        Some((first, remains)) if first.eq_ignore_ascii_case("do") => remains,
        _ => &m[..],
    };
    match m {
        [a, b] => a.eq_ignore_ascii_case("show") && b.eq_ignore_ascii_case("devices"),
        [a, b, c] => {
            a.eq_ignore_ascii_case("show")
                && b.eq_ignore_ascii_case("devices")
                && c.eq_ignore_ascii_case("list")
        }
        _ => false,
    }
}

/// Parses `show devices authgroups [group <name>]` (including `do show ...` in config mode).
pub fn parse_show_authgroups(line: &str) -> Option<Result<Option<String>, String>> {
    let tokens = words(line);
    let offset = usize::from(
        tokens
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("do")),
    );
    if tokens.len() < offset + 3
        || !tokens[offset].eq_ignore_ascii_case("show")
        || !tokens[offset + 1].eq_ignore_ascii_case("devices")
        || !tokens[offset + 2].eq_ignore_ascii_case("authgroups")
    {
        return None;
    }
    match &tokens[offset + 3..] {
        [] => Some(Ok(None)),
        [kw, name] if kw.eq_ignore_ascii_case("group") => {
            if valid_authgroup_name(name) {
                Some(Ok(Some((*name).to_owned())))
            } else {
                Some(Err(format!("invalid authgroup name '{name}'")))
            }
        }
        _ => Some(Err(
            "usage : show devices authgroups [group <name>]".to_owned()
        )),
    }
}

/// Renders `/tailf-ncs:devices/authgroups` from a projected [`nos_data::tree::DataTree`] into a
/// CRLF table containing only non-secret metadata (`GROUP`, `MAP`, `REMOTE-USER`, `PASSWORD`,
/// `SSH-KEY`, `FINGERPRINT`).
pub fn render_authgroups_tree(
    tree: &nos_data::tree::DataTree,
    filter_group: Option<&str>,
) -> String {
    let Ok(groups_root) = nos_data::path::DataPath::parse("/tailf-ncs:devices/authgroups") else {
        return "No authgroup configured.\r\n".to_owned();
    };
    let Some(authgroups_view) = tree.obtain(&groups_root) else {
        return match filter_group {
            Some(name) => format!("% No authgroup named {name}.\r\n"),
            None => "No authgroup configured.\r\n".to_owned(),
        };
    };
    let mut rows: Vec<[String; 6]> = Vec::new();
    let child_val = |parent: nos_data::tree::NodeView<'_>, leaf: &str| -> Option<String> {
        parent
            .children()
            .into_iter()
            .find(|c| c.name() == leaf)
            .and_then(|c| c.value())
            .map(nos_data::value::DataValue::canonical_form)
    };
    let push_entry = |rows: &mut Vec<[String; 6]>,
                      group_name: &str,
                      map_label: String,
                      entry_view: nos_data::tree::NodeView<'_>| {
        let remote = child_val(entry_view, "remote-name").unwrap_or_else(|| "-".to_owned());
        let has_pw = match child_val(entry_view, "password-configured").as_deref() {
            Some("true") => "configured",
            _ => "no",
        };
        let key_col = if child_val(entry_view, "ssh-key-configured").as_deref() == Some("true") {
            child_val(entry_view, "ssh-key-algorithm").unwrap_or_else(|| "configured".to_owned())
        } else {
            "no".to_owned()
        };
        let fp = child_val(entry_view, "ssh-key-fingerprint").unwrap_or_else(|| "-".to_owned());
        rows.push([
            group_name.to_owned(),
            map_label,
            remote,
            has_pw.to_owned(),
            key_col,
            fp,
        ]);
    };
    for group_view in authgroups_view.children() {
        if group_view.name() != "group" {
            continue;
        }
        let Some(group_name) = child_val(group_view, "name") else {
            continue;
        };
        if filter_group.is_some_and(|wanted| wanted != group_name) {
            continue;
        }
        let mut had_map = false;
        for child in group_view.children() {
            if child.name() == "default-map" {
                push_entry(&mut rows, &group_name, "default-map".to_owned(), child);
                had_map = true;
            } else if child.name() == "user" {
                let u = child_val(child, "name").unwrap_or_else(|| "?".to_owned());
                push_entry(&mut rows, &group_name, format!("umap:{u}"), child);
                had_map = true;
            }
        }
        if !had_map {
            rows.push([
                group_name,
                "-".to_owned(),
                "-".to_owned(),
                "no".to_owned(),
                "no".to_owned(),
                "-".to_owned(),
            ]);
        }
    }
    if rows.is_empty() {
        return match filter_group {
            Some(name) => format!("% No authgroup named {name}.\r\n"),
            None => "No authgroup configured.\r\n".to_owned(),
        };
    }
    let titles = [
        "GROUP",
        "MAP",
        "REMOTE-USER",
        "PASSWORD",
        "SSH-KEY",
        "FINGERPRINT",
    ];
    let mut widths = titles.map(str::len);
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let fmt_line = |vals: [&str; 6]| {
        let mut s = String::new();
        for (idx, (val, width)) in vals.iter().zip(widths).enumerate() {
            s.push_str(val);
            if idx + 1 < vals.len() {
                let pad = width.saturating_sub(val.chars().count()) + 2;
                s.extend(std::iter::repeat_n(' ', pad));
            }
        }
        s.push_str("\r\n");
        s
    };
    let mut out = fmt_line(titles);
    for row in &rows {
        out.push_str(&fmt_line([
            &row[0], &row[1], &row[2], &row[3], &row[4], &row[5],
        ]));
    }
    out
}

/// Parses the direct device summary command, including `do` in configuration mode.
pub fn parse_show_device(line: &str) -> Option<&str> {
    let tokens = words(line);
    let offset = usize::from(
        tokens
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("do")),
    );
    (tokens.len() == offset + 4
        && tokens[offset].eq_ignore_ascii_case("show")
        && tokens[offset + 1].eq_ignore_ascii_case("devices")
        && tokens[offset + 2].eq_ignore_ascii_case("device"))
    .then(|| tokens[offset + 3])
}

/// The table of `show devices list`: name, address, port, profile and sync state, one
/// device per line, `-` for an unknown column. Lines end with `\r\n`.
///
/// ```
/// use nos_north::cli_interactive::devices::render_list;
/// use nos_north::tls::DeviceSummary;
/// use nos_store::engine::DeviceId;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let text = render_list(&[DeviceSummary {
///     id: DeviceId::new("r1")?,
///     address: Some("192.0.2.1".to_owned()),
///     port: Some(830),
///     profile: Some("example".to_owned()),
///     sync: None,
/// }]);
/// assert!(text.contains("r1") && text.contains("192.0.2.1") && text.contains("830"));
/// # Ok(()) }
/// ```
pub fn render_list(rows: &[DeviceSummary]) -> String {
    if rows.is_empty() {
        return "No device declared.\r\n".to_owned();
    }
    let cells: Vec<[String; 5]> = rows
        .iter()
        .map(|row| {
            [
                row.id.to_string(),
                row.address.clone().unwrap_or_else(|| "-".to_owned()),
                row.port
                    .map_or_else(|| "-".to_owned(), |port| port.to_string()),
                row.profile.clone().unwrap_or_else(|| "-".to_owned()),
                row.sync.clone().unwrap_or_else(|| "-".to_owned()),
            ]
        })
        .collect();
    let titles = ["NAME", "ADDRESS", "PORT", "PROFILE", "SYNC"];
    let mut widths = titles.map(str::len);
    for row in &cells {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |values: [&str; 5]| {
        let mut text = String::new();
        for (index, (value, width)) in values.iter().zip(widths).enumerate() {
            text.push_str(value);
            if index + 1 < values.len() {
                let padding = width.saturating_sub(value.chars().count()) + 2;
                text.extend(std::iter::repeat_n(' ', padding));
            }
        }
        text.push_str("\r\n");
        text
    };
    let mut out = line(titles);
    for row in &cells {
        out.push_str(&line([&row[0], &row[1], &row[2], &row[3], &row[4]]));
    }
    out
}

fn id(text: &str) -> Result<DeviceId, String> {
    DeviceId::new(text)
        .map_err(|_| "invalid device name (letters, digits, '.', '_' and '-' only)".to_owned())
}

/// Parses a line. `None`: not a device management line. `Some(Err(message))`:
/// incorrect usage; the message never repeats an argument of `identifiers`.
///
/// ```
/// use nos_north::cli_interactive::devices::{parse, DeviceLine};
///
/// assert!(parse("devices device r1 config ex top").is_none());
/// assert!(matches!(parse("devices device r1 sync-from"), Some(Ok(DeviceLine::Action(_)))));
/// ```
pub fn parse(line: &str) -> Option<Result<DeviceLine, String>> {
    let m = words(line);
    let (removal, m) = match m.split_first() {
        Some((first, remains)) if first.eq_ignore_ascii_case("no") => (true, remains.to_vec()),
        _ => (false, m),
    };
    if !removal
        && m.len() >= 2
        && m[0].eq_ignore_ascii_case("devices")
        && m[1].eq_ignore_ascii_case("migrate")
    {
        return Some(parse_bulk_migrate(&m[2..]));
    }
    if !removal
        && m.len() >= 2
        && m[0].eq_ignore_ascii_case("devices")
        && m[1].eq_ignore_ascii_case("fetch-ssh-host-keys")
    {
        return Some(match &m[2..] {
            [] => Ok(DeviceLine::FetchAllHostKeys { replace: false }),
            [flag] if flag.eq_ignore_ascii_case("replace") => {
                Ok(DeviceLine::FetchAllHostKeys { replace: true })
            }
            _ => Err("usage : devices fetch-ssh-host-keys [replace]".to_owned()),
        });
    }
    if m.len() >= 2
        && m[0].eq_ignore_ascii_case("devices")
        && m[1].eq_ignore_ascii_case("authgroups")
    {
        return Some(parse_authgroups_line(removal, &m[2..]));
    }
    if !removal && m.first().is_some_and(|w| w.eq_ignore_ascii_case("devices")) && m.len() < 3 {
        return Some(Err(match m.get(1) {
            None => "incomplete command: expected `device` (type ? for help)".to_owned(),
            Some(w) if w.eq_ignore_ascii_case("device") => {
                "incomplete command: expected a device name (type ? for help)".to_owned()
            }
            Some(_) => return None,
        }));
    }
    if m.len() < 3 || !m[0].eq_ignore_ascii_case("devices") || !m[1].eq_ignore_ascii_case("device")
    {
        return None;
    }
    let sequence = &m[3..];
    let word = sequence.first().map(|s| s.to_ascii_lowercase());
    if removal {
        if !sequence.is_empty() {
            // `no devices device r1 config ...`: usual path.
            return None;
        }
        return Some(id(m[2]).map(DeviceLine::Removal));
    }
    let Some(word) = word else {
        return Some(Err(
            "incomplete command: expected an action or field after the device name (type ? for help)"
                .to_owned(),
        ));
    };
    let kind = match word.as_str() {
        "address" | "port" | "profile" | "authgroup" | "credentials" | "device-type" | "ssh"
        | "sync-from" | "load-models" | "check-sync" | "compare-config" | "generate-profile"
        | "migrate" => word.as_str(),
        _ => return None,
    };
    Some(parse_family(m[2], kind, &sequence[1..]))
}

fn parse_authgroups_line(removal: bool, args: &[&str]) -> Result<DeviceLine, String> {
    if removal {
        return match args {
            [kw, group] if kw.eq_ignore_ascii_case("group") => {
                if !valid_authgroup_name(group) {
                    return Err("invalid authgroup name (letters, digits, '.', '_' and '-', 63 characters at most)".to_owned());
                }
                Ok(DeviceLine::AuthgroupDelete {
                    group: (*group).to_owned(),
                })
            }
            _ => Err("usage : no devices authgroups group <name>".to_owned()),
        };
    }
    let usage = "usage : devices authgroups group <name> (default-map | umap <local-user>) (remote-name <user> | remote-password | ssh-private-key)";
    let Some(kw) = args.first() else {
        return Err(usage.to_owned());
    };
    if !kw.eq_ignore_ascii_case("group") {
        return Err(usage.to_owned());
    }
    let Some(group) = args.get(1) else {
        return Err(usage.to_owned());
    };
    if !valid_authgroup_name(group) {
        return Err(
            "invalid authgroup name (letters, digits, '.', '_' and '-', 63 characters at most)"
                .to_owned(),
        );
    }
    let (umap_user, tail) = match args.get(2) {
        Some(map_kw) if map_kw.eq_ignore_ascii_case("default-map") => (None, &args[3..]),
        Some(map_kw) if map_kw.eq_ignore_ascii_case("umap") => {
            let Some(local_user) = args.get(3) else {
                return Err(usage.to_owned());
            };
            if local_user.is_empty()
                || local_user.len() > 64
                || local_user.chars().any(char::is_control)
            {
                return Err("invalid local umap username".to_owned());
            }
            (Some((*local_user).to_owned()), &args[4..])
        }
        _ => return Err(usage.to_owned()),
    };
    let Some(leaf) = tail.first() else {
        return Err(usage.to_owned());
    };
    if leaf.eq_ignore_ascii_case("remote-name") {
        return match &tail[1..] {
            [remote_name]
                if !remote_name.is_empty()
                    && remote_name.len() <= 128
                    && !remote_name.chars().any(char::is_control) =>
            {
                Ok(DeviceLine::AuthgroupRemoteName {
                    group: (*group).to_owned(),
                    umap_user,
                    remote_name: (*remote_name).to_owned(),
                })
            }
            _ => Err(usage.to_owned()),
        };
    }
    let secret_kind = if leaf.eq_ignore_ascii_case("remote-password") {
        Some(AuthgroupSecretKind::RemotePassword)
    } else if leaf.eq_ignore_ascii_case("ssh-private-key")
        || leaf.eq_ignore_ascii_case("private-key")
    {
        Some(AuthgroupSecretKind::SshPrivateKey)
    } else {
        None
    };
    if let Some(kind) = secret_kind {
        if tail.len() > 1 {
            return Err(
                "secrets must never be typed inline on the command line; enter the command without value for a non-echoed prompt"
                    .to_owned(),
            );
        }
        return Ok(DeviceLine::AuthgroupSecretPrompt {
            group: (*group).to_owned(),
            umap_user,
            kind,
        });
    }
    Err(usage.to_owned())
}

fn parse_bulk_migrate(args: &[&str]) -> Result<DeviceLine, String> {
    let usage = "usage : devices migrate device [<d1> <d2> ...] new-ned-id <id> [dry-run] [no-networking] [verbose]";
    if args
        .first()
        .is_none_or(|word| !word.eq_ignore_ascii_case("device"))
    {
        return Err(usage.to_owned());
    }
    let Some(target_at) = args
        .iter()
        .position(|word| word.eq_ignore_ascii_case("new-ned-id"))
    else {
        return Err(usage.to_owned());
    };
    if target_at < 1 || target_at + 1 >= args.len() {
        return Err(usage.to_owned());
    }
    let devices = args[1..target_at]
        .iter()
        .map(|name| DeviceId::new(name).map_err(|_| format!("invalid device identifier '{name}'")))
        .collect::<Result<Vec<_>, _>>()?;
    let new_ned_id = args[target_at + 1];
    if new_ned_id.is_empty()
        || new_ned_id.len() > 1024
        || new_ned_id.chars().any(char::is_control)
        || args[target_at + 2..]
            .iter()
            .any(|word| !["dry-run", "no-networking", "verbose"].contains(word))
    {
        return Err(usage.to_owned());
    }
    let options = &args[target_at + 2..];
    for option in ["dry-run", "no-networking", "verbose"] {
        if options.iter().filter(|word| **word == option).count() > 1 {
            return Err(format!("duplicate migrate option '{option}'"));
        }
    }
    Ok(DeviceLine::BulkMigrate {
        devices,
        new_ned_id: new_ned_id.to_owned(),
        dry_run: options.contains(&"dry-run"),
        no_networking: options.contains(&"no-networking"),
        verbose: options.contains(&"verbose"),
    })
}

fn parse_family(name: &str, kind: &str, args: &[&str]) -> Result<DeviceLine, String> {
    let ident = id(name)?;
    let usage = |form: &str| format!("usage : {form}");
    let field = |c| {
        Ok(DeviceLine::Field {
            id: ident.clone(),
            field: c,
        })
    };
    match kind {
        "address" => match args {
            [value] if !value.chars().any(|c| c.is_control() || c == '/') && value.len() <= 255 => {
                field(DeviceField::Address((*value).to_owned()))
            }
            _ => Err(usage("devices device <name> address <address>")),
        },
        "port" => match args {
            [value] => match value.parse::<u16>() {
                Ok(p) if p != 0 => field(DeviceField::Port(p)),
                _ => Err("invalid port (1 to 65535)".to_owned()),
            },
            _ => Err(usage("devices device <name> port <1-65535>")),
        },
        "profile" => match args {
            [value] if !value.is_empty() && value.len() <= 64 => {
                field(DeviceField::Profile((*value).to_owned()))
            }
            _ => Err(usage("devices device <name> profile <profile>")),
        },
        "authgroup" => match args {
            [value] if valid_authgroup_name(value) => {
                field(DeviceField::Authgroup((*value).to_owned()))
            }
            [_] => Err(
                "invalid authgroup name (letters, digits, '.', '_' and '-', 63 characters at most)"
                    .to_owned(),
            ),
            _ => Err(usage("devices device <name> authgroup <authgroup>")),
        },
        "credentials" => match args {
            [u, p] if valid_variable_name(u) && valid_variable_name(p) => {
                field(DeviceField::Credentials((*u).to_owned(), (*p).to_owned()))
            }
            [_, _] => Err(
                "identifiers: an environment variable name is expected (letters, digits and '_'); never the secret itself"
                    .to_owned(),
            ),
            _ => Err(usage(
                "devices device <name> credentials <USER_VARIABLE> <PASSWORD_VARIABLE>",
            )),
        },
        "device-type" => match args {
            [netconf, ned_id, value]
                if netconf.eq_ignore_ascii_case("netconf")
                    && ned_id.eq_ignore_ascii_case("ned-id")
                    && !value.is_empty()
                    && value.len() <= 512
                    && !value.chars().any(char::is_control) =>
            {
                field(DeviceField::NedId((*value).to_owned()))
            }
            _ => Err(usage(
                "devices device <name> device-type netconf ned-id <prefix:identity>",
            )),
        },
        "ssh" => match args {
            [a] if a.eq_ignore_ascii_case("fetch-host-keys") => Ok(DeviceLine::Action(
                DeviceRequest::RecoverHostKeys(ident),
            )),
            [a, r]
                if a.eq_ignore_ascii_case("fetch-host-keys")
                    && r.eq_ignore_ascii_case("replace") =>
            {
                Ok(DeviceLine::FetchHostKeysReplace(ident))
            }
            _ => Err(usage("devices device <name> ssh fetch-host-keys [replace]")),
        },
        "generate-profile" => match args {
            [name] if valid_profile_name(name) => Ok(DeviceLine::GenerateProfile {
                id: ident,
                name: (*name).to_owned(),
            }),
            [_] => Err(
                "invalid profile name (lowercase letters, digits and '-', 63 characters at most, starting with a lowercase letter or digit)"
                    .to_owned(),
            ),
            _ => Err(usage("devices device <name> generate-profile <profile-name>")),
        },
        "check-sync" | "compare-config"
            if matches!(args, [word] if word.eq_ignore_ascii_case("deep")) =>
        {
            Ok(DeviceLine::ActionDeep(if kind == "check-sync" {
                DeviceRequest::CheckSync(ident)
            } else {
                DeviceRequest::CompareConfig(ident)
            }))
        }
        "check-sync" | "compare-config" if !args.is_empty() => {
            Err(usage(&format!("devices device <name> {kind} [deep]")))
        }
        "sync-from" if !args.is_empty() => Err(usage("devices device <name> sync-from")),
        "load-models" if !args.is_empty() => Err(usage("devices device <name> load-models")),
        "load-models" => Ok(DeviceLine::Action(DeviceRequest::LoadModels(ident))),
        "sync-from" => Ok(DeviceLine::Action(DeviceRequest::SyncFrom(ident))),
        "check-sync" => Ok(DeviceLine::Action(DeviceRequest::CheckSync(ident))),
        "migrate" => {
            if args.len() < 2 || args[0] != "new-ned-id" {
                return Err(usage(
                    "devices device <name> migrate new-ned-id <id> [dry-run] [no-networking] [verbose]",
                ));
            }
            let new_ned_id = args[1];
            if new_ned_id.is_empty()
                || new_ned_id.len() > 1024
                || new_ned_id.chars().any(char::is_control)
            {
                return Err("invalid new NED identity".to_owned());
            }
            let (mut dry_run, mut no_networking, mut verbose) = (false, false, false);
            for option in &args[2..] {
                let selected = match *option {
                    "dry-run" => &mut dry_run,
                    "no-networking" => &mut no_networking,
                    "verbose" => &mut verbose,
                    _ => {
                        return Err(usage(
                            "devices device <name> migrate new-ned-id <id> [dry-run] [no-networking] [verbose]",
                        ));
                    }
                };
                if *selected {
                    return Err(format!("duplicate migrate option '{option}'"));
                }
                *selected = true;
            }
            Ok(DeviceLine::Action(DeviceRequest::Migrate {
                device: ident,
                new_ned_id: new_ned_id.to_owned(),
                dry_run,
                no_networking,
                verbose,
            }))
        }
        _ => Ok(DeviceLine::Action(DeviceRequest::CompareConfig(
            ident,
        ))),
    }
}

/// Pending changes of a `commit`, per device, in arrival order.
#[derive(Debug, Default, Clone)]
pub struct Waiting {
    elements: Vec<(DeviceId, Element)>,
}

#[derive(Debug, Clone)]
enum Element {
    Record(NorthDeviceRecord),
    Removal,
}

impl Waiting {
    /// Nothing pending.
    pub fn is_empty(&self) -> bool {
        self.elements.is_empty()
    }

    /// Discards everything.
    pub fn clear(&mut self) {
        self.elements.clear();
    }

    fn position(&self, id: &DeviceId) -> Option<usize> {
        self.elements.iter().position(|(i, _)| i == id)
    }

    /// Records a field; a pending removal for the same device is replaced.
    pub fn field(&mut self, id: DeviceId, field: DeviceField) {
        let pos = match self.position(&id) {
            Some(p) => p,
            None => {
                self.elements.push((
                    id.clone(),
                    Element::Record(NorthDeviceRecord {
                        id: id.clone(),
                        address: None,
                        port: None,
                        profile: None,
                        identifiers: None,
                    }),
                ));
                self.elements.len() - 1
            }
        };
        if matches!(self.elements[pos].1, Element::Removal) {
            self.elements[pos].1 = Element::Record(NorthDeviceRecord {
                id,
                address: None,
                port: None,
                profile: None,
                identifiers: None,
            });
        }
        if let Element::Record(f) = &mut self.elements[pos].1 {
            match field {
                DeviceField::Address(a) => f.address = Some(a),
                DeviceField::Port(p) => f.port = Some(p),
                DeviceField::Profile(p) => {
                    f.profile = Some(with_profile(f.profile.take(), p));
                }
                DeviceField::Credentials(u, m) => f.identifiers = Some((u, m)),
                DeviceField::Authgroup(ag) => {
                    f.identifiers = Some((AUTHGROUP_IDENTIFIERS_SENTINEL.to_owned(), ag));
                }
                DeviceField::NedId(ned_id) => {
                    f.profile = Some(with_ned_id(f.profile.take(), ned_id));
                }
            }
        }
    }

    /// Records a removal (replaces the pending fields of the same device).
    pub fn removal(&mut self, id: DeviceId) {
        match self.position(&id) {
            Some(p) => self.elements[p].1 = Element::Removal,
            None => self.elements.push((id, Element::Removal)),
        }
    }

    /// The requests in arrival order.
    pub fn requests(&self) -> Vec<DeviceRequest> {
        self.elements
            .iter()
            .map(|(id, e)| match e {
                Element::Record(f) => DeviceRequest::Declare(f.clone()),
                Element::Removal => DeviceRequest::Remove(id.clone()),
            })
            .collect()
    }

    /// Removes from the pending list the devices whose request succeeded.
    pub fn remove_facts(&mut self, done: &[DeviceId]) {
        self.elements.retain(|(i, _)| !done.contains(i));
    }

    /// Text of `commit dry-run`: one line per device, without any identifier value.
    pub fn preview(&self) -> String {
        let mut s = String::new();
        for (id, e) in &self.elements {
            match e {
                Element::Removal => s.push_str(&format!("devices device {id} : removal\r\n")),
                Element::Record(f) => {
                    let mut parts = Vec::new();
                    if let Some(a) = &f.address {
                        parts.push(format!("address {a}"));
                    }
                    if let Some(p) = f.port {
                        parts.push(format!("port {p}"));
                    }
                    if let Some(p) = &f.profile {
                        if let Some((ned_id, profile)) = split_ned_id_profile(p) {
                            parts.push(format!("device-type netconf ned-id {ned_id}"));
                            if !profile.is_empty() {
                                parts.push(format!("profile {profile}"));
                            }
                        } else {
                            parts.push(format!("profile {p}"));
                        }
                    }
                    if let Some((u, m)) = &f.identifiers {
                        if u == AUTHGROUP_IDENTIFIERS_SENTINEL {
                            parts.push(format!("authgroup {m}"));
                        } else {
                            parts.push(format!("credentials {u} {m}"));
                        }
                    }
                    s.push_str(&format!("devices device {id} : {}\r\n", parts.join(", ")));
                }
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_device_summary_accepts_operational_and_do_forms() {
        assert_eq!(parse_show_device("show devices device r1"), Some("r1"));
        assert_eq!(parse_show_device("do show devices device r2"), Some("r2"));
        assert_eq!(parse_show_device("show devices device r1 config"), None);
        assert_eq!(parse_show_device("show devices"), None);
    }

    #[test]
    fn equipment_completion_filters_names_and_hides_writes() {
        let Ok(id) = DeviceId::new("sros1") else {
            return;
        };
        let names = vec![id];
        let Some(proposals) =
            completer_equipements("devices device sr", ModeCli::Operational, &names, false)
        else {
            panic!("recognized device family");
        };
        assert_eq!(proposals[0].text, "sros1");
        let Some(proposals) = completer_equipements(
            "devices device sros1 ",
            ModeCli::Configuration,
            &names,
            false,
        ) else {
            panic!("recognized device family");
        };
        let texts = proposals
            .iter()
            .map(|p| p.text.as_str())
            .collect::<Vec<_>>();
        assert!(texts.contains(&"check-sync"));
        assert!(!texts.contains(&"sync-from"));
    }

    #[test]
    fn netconf_ned_identity_is_a_pending_device_field() {
        let Some(Ok(DeviceLine::Field {
            field: DeviceField::NedId(value),
            ..
        })) = parse("devices device r1 device-type netconf ned-id x-nc-1.0:x-nc-1.0")
        else {
            panic!("NETCONF NED identity should parse as a device field");
        };
        assert_eq!(value, "x-nc-1.0:x-nc-1.0");
    }

    #[test]
    fn pending_ned_identity_survives_profile_edits_and_is_previewed() {
        let id = DeviceId::new("r1").expect("device name");
        let mut waiting = Waiting::default();
        waiting.field(
            id.clone(),
            DeviceField::NedId("x-nc-1.0:x-nc-1.0".to_owned()),
        );
        waiting.field(id, DeviceField::Profile("explicit".to_owned()));
        let requests = waiting.requests();
        let [DeviceRequest::Declare(record)] = requests.as_slice() else {
            panic!("pending fields should produce one declaration");
        };
        assert!(record.profile.as_deref().is_some_and(|value| {
            split_ned_id_profile(value).is_some_and(|(ned_id, profile)| {
                ned_id == "x-nc-1.0:x-nc-1.0" && profile == "explicit"
            })
        }));
        assert!(
            waiting
                .preview()
                .contains("device-type netconf ned-id x-nc-1.0:x-nc-1.0")
        );
    }

    #[test]
    fn config_path_uses_the_regular_completer() {
        let Ok(id) = DeviceId::new("sros1") else {
            return;
        };
        assert!(
            completer_equipements(
                "devices device sros1 config ex",
                ModeCli::Configuration,
                &[id],
                true,
            )
            .is_none()
        );
    }

    #[test]
    fn ned_id_completion_offers_loaded_identities_and_filters_prefixes() {
        let ids = vec![
            "x-nc-1.0:x-nc-1.0".to_owned(),
            "x-nc-2.0:x-nc-2.0".to_owned(),
        ];
        let proposals = completer_equipements_with_ned_ids(
            "devices device r1 device-type netconf ned-id x-nc-2",
            ModeCli::Configuration,
            &[],
            &ids,
            true,
        )
        .expect("completion applies to NED identity values");
        assert_eq!(proposals.len(), 1);
        assert_eq!(proposals[0].text, "x-nc-2.0:x-nc-2.0");
        let all = completer_equipements_with_ned_ids(
            "devices device r1 device-type netconf ned-id ",
            ModeCli::Configuration,
            &[],
            &ids,
            true,
        )
        .expect("help lists loaded identities");
        assert_eq!(
            all.iter().map(|p| p.text.as_str()).collect::<Vec<_>>(),
            ids.iter().map(String::as_str).collect::<Vec<_>>()
        );
    }

    #[test]
    fn parse_fields_and_actions() {
        assert!(matches!(
            parse("devices device r1 address 10.0.0.1"),
            Some(Ok(DeviceLine::Field { .. }))
        ));
        assert!(parse("show devices device r1 config").is_none());
        assert!(parse("no devices device r1 config ex").is_none());
        assert!(matches!(
            parse("no devices device r1"),
            Some(Ok(DeviceLine::Removal(_)))
        ));
        assert!(matches!(parse("devices device r1 port 0"), Some(Err(_))));
    }

    fn texts(proposals: Option<Vec<Proposal>>) -> Vec<String> {
        proposals
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.text)
            .collect()
    }

    fn names() -> Vec<DeviceId> {
        ["pe-nantes", "pe-paris", "p1"]
            .iter()
            .filter_map(|n| DeviceId::new(n).ok())
            .collect()
    }

    #[test]
    fn completion_walks_devices_device_name_and_actions() {
        let n = names();
        let op = ModeCli::Operational;
        let cf = ModeCli::Configuration;
        // `devi` is left to the root completer (it also proposes the other root words).
        assert!(completer_equipements("devi", op, &n, true).is_none());
        assert_eq!(
            texts(completer_equipements("devices ", op, &n, true)),
            ["device"]
        );
        assert_eq!(
            texts(completer_equipements("devices dev", op, &n, true)),
            ["device"]
        );
        assert_eq!(
            texts(completer_equipements("devices device pe-", cf, &n, true)),
            ["pe-nantes", "pe-paris"]
        );
        assert_eq!(
            texts(completer_equipements("devices device ", op, &n, true)).len(),
            3
        );
        let configuration = texts(completer_equipements(
            "devices device pe-nantes ",
            cf,
            &n,
            true,
        ));
        for word in [
            "address",
            "port",
            "profile",
            "credentials",
            "config",
            "check-sync",
            "compare-config",
            "ssh",
            "sync-from",
            "load-models",
            "generate-profile",
            "migrate",
        ] {
            assert!(configuration.iter().any(|w| w == word), "{word}");
        }
        let operational = texts(completer_equipements(
            "devices device pe-nantes ",
            op,
            &n,
            true,
        ));
        assert!(operational.iter().any(|w| w == "load-models"));
        assert!(!operational.iter().any(|w| w == "address" || w == "config"));
        assert_eq!(
            texts(completer_equipements(
                "devices device pe-nantes load",
                op,
                &n,
                true
            )),
            ["load-models"]
        );
        // Without the write right, `load-models` is hidden like the other write actions.
        let read_only = texts(completer_equipements("devices device p1 ", op, &n, false));
        assert!(!read_only.iter().any(|w| w == "load-models"));
        assert!(read_only.iter().any(|w| w == "check-sync"));
    }

    #[test]
    fn completion_of_show_devices_proposes_list_in_both_modes() {
        let n = names();
        for (line, mode) in [
            ("show devices ", ModeCli::Operational),
            ("show devices l", ModeCli::Operational),
            ("show devices ", ModeCli::Configuration),
            ("do show devices ", ModeCli::Configuration),
        ] {
            assert_eq!(
                texts(completer_equipements(line, mode, &n, true)),
                ["list"],
                "{line}"
            );
        }
        // `show devi` is completed by the generic `show` choices.
        assert!(completer_equipements("show devi", ModeCli::Operational, &n, true).is_none());
        assert!(
            texts(completer_equipements(
                "show devices list ",
                ModeCli::Operational,
                &n,
                true
            ))
            .is_empty()
        );
    }

    #[test]
    fn load_models_is_an_immediate_device_action() {
        assert!(matches!(
            parse("devices device r1 load-models"),
            Some(Ok(DeviceLine::Action(DeviceRequest::LoadModels(id)))) if id.as_str() == "r1"
        ));
        assert!(matches!(
            parse("devices device r1 load-models now"),
            Some(Err(_))
        ));
        let Ok(r1) = DeviceId::new("r1") else {
            return;
        };
        assert_eq!(
            DeviceRequest::LoadModels(r1).action(),
            crate::tls::AccessAction::Write
        );
    }

    #[test]
    fn migrate_parses_target_and_all_supported_flags() {
        assert!(matches!(
            parse("devices device r1 migrate new-ned-id x-nc-2.0 dry-run no-networking verbose"),
            Some(Ok(DeviceLine::Action(DeviceRequest::Migrate {
                ref device,
                ref new_ned_id,
                dry_run: true,
                no_networking: true,
                verbose: true,
            }))) if device.as_str() == "r1" && new_ned_id == "x-nc-2.0"
        ));
        for line in [
            "devices device r1 migrate",
            "devices device r1 migrate new-ned-id",
            "devices device r1 migrate new-ned-id x-nc-2.0 unsupported",
            "devices device r1 migrate new-ned-id x-nc-2.0 dry-run dry-run",
        ] {
            assert!(matches!(parse(line), Some(Err(_))), "{line}");
        }
    }

    #[test]
    fn bulk_migrate_parses_selected_and_implicit_all_devices() {
        assert_eq!(
            parse("devices migrate device r1 r2 new-ned-id x-nc-2.0 dry-run verbose"),
            Some(Ok(DeviceLine::BulkMigrate {
                devices: vec![DeviceId::new("r1").unwrap(), DeviceId::new("r2").unwrap()],
                new_ned_id: "x-nc-2.0".to_owned(),
                dry_run: true,
                no_networking: false,
                verbose: true,
            }))
        );
        assert!(matches!(
            parse("devices migrate device new-ned-id x-nc-2.0 no-networking"),
            Some(Ok(DeviceLine::BulkMigrate { devices, no_networking: true, .. })) if devices.is_empty()
        ));
    }

    #[test]
    fn incomplete_device_lines_explain_what_is_missing() {
        for line in ["devices", "devices device", "devices device r1"] {
            match parse(line) {
                Some(Err(message)) => assert!(message.contains("incomplete command"), "{line}"),
                other => panic!("{line}: {other:?}"),
            }
        }
    }

    #[test]
    fn show_devices_alone_is_the_short_form_of_the_list() {
        assert!(is_list_line("show devices"));
        assert!(is_list_line("do show devices"));
        assert!(!is_list_line("show devices device"));
    }

    #[test]
    fn line_sensitive_only_if_argument_invalid() {
        assert!(line_sensitive("devices device r1 credentials U hunter2!"));
        assert!(!line_sensitive("devices device r1 credentials U P"));
        assert!(!line_sensitive("devices device r1 address x"));
    }

    #[test]
    fn waiting_merges_fields() {
        let Ok(r1) = DeviceId::new("r1") else {
            return;
        };
        let mut a = Waiting::default();
        a.field(r1.clone(), DeviceField::Port(830));
        a.field(r1.clone(), DeviceField::Address("h".into()));
        assert_eq!(a.requests().len(), 1);
        a.removal(r1);
        assert!(matches!(a.requests()[0], DeviceRequest::Remove(_)));
    }

    #[test]
    fn completion_covers_show_configuration_devices_no_and_device_type_steps() {
        let n = names();
        let ids = vec!["sros-nc:sros-nc".to_owned(), "ios-nc:ios-nc".to_owned()];
        let op = ModeCli::Operational;
        let cf = ModeCli::Configuration;

        // `show configuration devices ...` and `show configuration commit changes devices ...`
        for prefix in [
            "show configuration devices ",
            "show running-config devices ",
            "show configuration commit changes devices ",
            "do show configuration devices ",
        ] {
            let mode = if prefix.starts_with("do ") { cf } else { op };
            assert_eq!(
                texts(completer_equipements(prefix, mode, &n, true)),
                ["device"],
                "{prefix}"
            );
        }
        assert_eq!(
            texts(completer_equipements(
                "show configuration devices device pe-",
                op,
                &n,
                true
            )),
            ["pe-nantes", "pe-paris"]
        );
        assert_eq!(
            texts(completer_equipements(
                "show configuration devices device pe-nantes ",
                op,
                &n,
                true
            )),
            ["config"]
        );
        assert!(
            completer_equipements(
                "show configuration devices device pe-nantes config ",
                op,
                &n,
                true
            )
            .is_none()
        );
        assert_eq!(
            texts(completer_equipements(
                "show devices device pe-nantes ",
                op,
                &n,
                true
            )),
            ["config"]
        );
        assert!(
            completer_equipements("show devices device pe-nantes config ", op, &n, true).is_none()
        );

        // `no devices device <id> ` only proposes `config`
        assert_eq!(
            texts(completer_equipements(
                "no devices device pe-nantes ",
                cf,
                &n,
                true
            )),
            ["config"]
        );

        // `device-type` step-by-step including partial words
        assert_eq!(
            texts(completer_equipements_with_ned_ids(
                "devices device pe-nantes device-type ",
                cf,
                &n,
                &ids,
                true
            )),
            ["netconf"]
        );
        assert_eq!(
            texts(completer_equipements_with_ned_ids(
                "devices device pe-nantes device-type n",
                cf,
                &n,
                &ids,
                true
            )),
            ["netconf"]
        );
        assert_eq!(
            texts(completer_equipements_with_ned_ids(
                "devices device pe-nantes device-type netconf ",
                cf,
                &n,
                &ids,
                true
            )),
            ["ned-id"]
        );
        assert_eq!(
            texts(completer_equipements_with_ned_ids(
                "devices device pe-nantes device-type netconf n",
                cf,
                &n,
                &ids,
                true
            )),
            ["ned-id"]
        );
        assert!(
            texts(completer_equipements_with_ned_ids(
                "devices device pe-nantes device-type netconf ned-id sros-nc:sros-nc ",
                cf,
                &n,
                &ids,
                true
            ))
            .is_empty()
        );

        // No duplicate proposals after complete action arguments
        assert_eq!(
            texts(completer_equipements(
                "devices device pe-nantes ssh ",
                op,
                &n,
                true
            )),
            ["fetch-host-keys"]
        );
        assert!(
            texts(completer_equipements(
                "devices device pe-nantes ssh fetch-host-keys ",
                op,
                &n,
                true
            ))
            .is_empty()
        );
        assert_eq!(
            texts(completer_equipements(
                "devices device pe-nantes check-sync ",
                op,
                &n,
                true
            )),
            ["deep"]
        );
        assert!(
            texts(completer_equipements(
                "devices device pe-nantes check-sync deep ",
                op,
                &n,
                true
            ))
            .is_empty()
        );

        // Field value hints
        assert_eq!(
            texts(completer_equipements(
                "devices device pe-nantes address ",
                cf,
                &n,
                true
            )),
            ["<address>"]
        );
        assert_eq!(
            texts(completer_equipements(
                "devices device pe-nantes credentials ",
                cf,
                &n,
                true
            )),
            ["<USER_VARIABLE>"]
        );
        assert_eq!(
            texts(completer_equipements(
                "devices device pe-nantes credentials USER_ENV ",
                cf,
                &n,
                true
            )),
            ["<PASSWORD_VARIABLE>"]
        );
    }
}
