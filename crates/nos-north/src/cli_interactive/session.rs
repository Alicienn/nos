//! Interactive CLI session (contract of WP402, J4): modes, line editing, `commit`, `show`.
//!
//! [`SessionCli`] is a **network-free state machine**: it receives the
//! bytes typed at the terminal and returns the bytes to
//! write. The SSH server (`netconf_server::session`, port 2024) creates it by `CliSessionFactory`
//! after authentication, knowing it only through [`SessionBytes`].
//!
//! # Lifecycle
//!
//! 1. **Opening**: the user is already authenticated (SSH) and registered
//!    in the `SessionRegistry` (`InfoSession`, unique session number shared with NETCONF and
//!    JSON-RPC). The session receives the terminal type and size (`pty-req`, `window-change` by
//!    `resize`), writes the banner and the `nos# ` prompt (operational mode).
//! 2. **Input**: line editing (backspace, left and right
//!    arrows, line history with up and down, `Ctrl-C` clears the
//!    line, `Ctrl-D` on an empty line exits, tab and `?` complete by
//!    [`super::analysis::complete_now`]); the line validated by Enter is parsed by [`super::analysis::parse_line`].
//! 3. **Commands**: each command calls the [`Core`](crate::tls::Core)
//!    with the user's identity. `configure` enters configuration mode on `candidate`;
//!    `commit` publishes (an M4 transaction, message `cli commit`, comment and label
//!    carried over); `abort` makes `candidate` identical to `running`.
//! 4. **Closing** (`exit` in operational mode, `Ctrl-D`, disconnect, inactivity if set):
//!    the `Core::session_terminated` releases the locks taken and cancels a confirmed commit not confirmed by
//!    `persist`, then the session leaves the registry; uncommitted changes of `candidate` remain in
//!    the `candidate` (shared) state and session exit reports them with a message.
//!
//! Body: WP419.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_north::cli_interactive::session::SessionCli;
//! use nos_north::netconf_server::session::TerminalParameters;
//! use nos_north::tls::{ListenersContext, InfoSession};
//!
//! # async fn example(context: Arc<ListenersContext>, info: InfoSession) {
//! let mut session = SessionCli::new_value(context, info, TerminalParameters::by_default());
//! let output = session.receive_bytes(b"show running-config\r").await;
//! println!("{}", output.bytes.len());
//! # }
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::analysis::{
    CliCommand, CliContext, CompareTarget, DryRunOutformat, ModeCli, OutputFilter, SourceShow,
    complete_now, parse_line, targeted_device,
};
use super::commit_list;
use super::devices::{self, DeviceLine, Waiting};
use super::pipes;
use crate::netconf_server::session::{
    CliSessionFactory, SessionBytes, SessionOutput, TerminalParameters,
};
use crate::tls::{
    Datastore, DryRunPreviewFormat, InfoSession, ListenersContext, NorthCommitOptions,
    NorthboundModification, ReadVersion,
};
use nos_data::codec_json::{JsonEncodingOptions, encoder_json};
use nos_data::codec_xml::{EncodingOptions, encoder_xml};
use nos_data::merge::{Edition, OperationKind};
use nos_store::engine::DeviceId;
use nos_txn::plan::ModificationTarget;
use nos_yang::schema::NodeKind;

const HISTORY_MAX: usize = 100;
const ESCAPE_MAX: usize = 16;
const HISTORY_LINE_MAX: usize = 4096;
const PASTE_DURATION_MAX: std::time::Duration = std::time::Duration::from_secs(5);
const PASTE_BYTES_MAX: usize = 1_048_576;

fn rendered_error(e: &crate::errors::NorthError) -> String {
    match e {
        crate::errors::NorthError::Protocol {
            path: Some(path), ..
        } => {
            format!("{e} ({path})")
        }
        _ => e.to_string(),
    }
}

fn line_contains_secret(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let words = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .collect::<Vec<_>>();
    ["password", "passwd", "secret", "token"]
        .iter()
        .any(|word| words.contains(word))
        || words
            .windows(2)
            .any(|pair| matches!(pair, ["private", "key"] | ["api", "key"]))
}

/// Longest common prefix of the words (on character boundaries).
fn common_prefix(words: &[&str]) -> String {
    let mut prefix = words.first().copied().unwrap_or("").to_owned();
    for word in words.iter().skip(1) {
        let common = prefix
            .chars()
            .zip(word.chars())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum::<usize>();
        prefix.truncate(common);
    }
    prefix
}

fn sanitize_package_output(text: &str) -> String {
    text.chars()
        .take(200)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn sanitize_package_detail(text: &str) -> String {
    text.lines()
        .map(sanitize_package_output)
        .collect::<Vec<_>>()
        .join("\n")
}

fn package_show_command(line: &str, mode: ModeCli) -> Option<Option<&str>> {
    let words = line.split_whitespace().collect::<Vec<_>>();
    let words = if mode == ModeCli::Configuration
        && words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("do"))
    {
        &words[1..]
    } else {
        &words[..]
    };
    if words.len() == 2
        && words[0].eq_ignore_ascii_case("show")
        && words[1].eq_ignore_ascii_case("packages")
    {
        return Some(None);
    }
    if words.len() == 4
        && words[0].eq_ignore_ascii_case("show")
        && words[1].eq_ignore_ascii_case("packages")
        && words[2].eq_ignore_ascii_case("package")
    {
        return Some(Some(words[3]));
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResourcePoolShowQuery {
    kind: Option<&'static str>,
    pool: Option<String>,
    show_allocations: bool,
}

fn parse_resource_pools_show_command(
    line: &str,
    mode: ModeCli,
    has_rm_module: bool,
) -> Option<Result<ResourcePoolShowQuery, String>> {
    if !has_rm_module {
        return None;
    }
    let words = line.split_whitespace().collect::<Vec<_>>();
    let (had_do, words) = if mode == ModeCli::Configuration
        && words.first().is_some_and(|w| w.eq_ignore_ascii_case("do"))
    {
        (true, &words[1..])
    } else {
        (false, &words[..])
    };
    if words.len() < 2
        || !words[0].eq_ignore_ascii_case("show")
        || !words[1].eq_ignore_ascii_case("resource-pools")
    {
        return None;
    }
    // In configuration mode without `do`, plain `show resource-pools` displays candidate config.
    if mode == ModeCli::Configuration && !had_do {
        return None;
    }
    let rest = &words[2..];
    match rest {
        [] => Some(Ok(ResourcePoolShowQuery {
            kind: None,
            pool: None,
            show_allocations: false,
        })),
        [w] if w.eq_ignore_ascii_case("allocations") => Some(Ok(ResourcePoolShowQuery {
            kind: None,
            pool: None,
            show_allocations: true,
        })),
        [kind_word, pool_name]
            if kind_word.eq_ignore_ascii_case("id") || kind_word.eq_ignore_ascii_case("ip") =>
        {
            let kind = if kind_word.eq_ignore_ascii_case("id") {
                "id"
            } else {
                "ip"
            };
            Some(Ok(ResourcePoolShowQuery {
                kind: Some(kind),
                pool: Some((*pool_name).to_owned()),
                show_allocations: false,
            }))
        }
        [kind_word, pool_name, alloc_word]
            if (kind_word.eq_ignore_ascii_case("id") || kind_word.eq_ignore_ascii_case("ip"))
                && alloc_word.eq_ignore_ascii_case("allocations") =>
        {
            let kind = if kind_word.eq_ignore_ascii_case("id") {
                "id"
            } else {
                "ip"
            };
            Some(Ok(ResourcePoolShowQuery {
                kind: Some(kind),
                pool: Some((*pool_name).to_owned()),
                show_allocations: true,
            }))
        }
        _ => Some(Err(
            "usage: show resource-pools [id <pool> | ip <pool>] [allocations]".to_owned(),
        )),
    }
}

enum ClusterCliCommand {
    ShowStatus,
    TransferLeadership(Option<u64>),
    SetReadOnly(bool),
    AddNode { id: u64, address: String },
    RemoveNode { id: u64 },
}

fn parse_cluster_cli_command(effective_line: &str) -> Option<Result<ClusterCliCommand, String>> {
    let words = effective_line.split_whitespace().collect::<Vec<_>>();
    if words.len() >= 2
        && words[0].eq_ignore_ascii_case("show")
        && words[1].eq_ignore_ascii_case("cluster")
    {
        if words.len() == 2 || (words.len() == 3 && words[2].eq_ignore_ascii_case("status")) {
            return Some(Ok(ClusterCliCommand::ShowStatus));
        }
        return Some(Err("usage: show cluster status".to_owned()));
    }
    if words
        .first()
        .is_none_or(|w| !w.eq_ignore_ascii_case("cluster"))
    {
        return None;
    }
    let Some(sub) = words.get(1) else {
        return Some(Err(
            "usage: cluster <transfer-leadership|read-only|add-node|remove-node> ...".to_owned(),
        ));
    };
    if sub.eq_ignore_ascii_case("transfer-leadership") || sub.eq_ignore_ascii_case("transfer") {
        match words.get(2..) {
            Some([]) | None => Some(Ok(ClusterCliCommand::TransferLeadership(None))),
            Some([target]) => match target.parse::<u64>().ok().filter(|n| *n > 0) {
                Some(id) => Some(Ok(ClusterCliCommand::TransferLeadership(Some(id)))),
                None => Some(Err(
                    "usage: cluster transfer-leadership [<node-id>]".to_owned()
                )),
            },
            Some([flag, target]) if flag.eq_ignore_ascii_case("--to") => {
                match target.parse::<u64>().ok().filter(|n| *n > 0) {
                    Some(id) => Some(Ok(ClusterCliCommand::TransferLeadership(Some(id)))),
                    None => Some(Err(
                        "usage: cluster transfer-leadership [<node-id>]".to_owned()
                    )),
                }
            }
            _ => Some(Err(
                "usage: cluster transfer-leadership [<node-id>]".to_owned()
            )),
        }
    } else if sub.eq_ignore_ascii_case("read-only") {
        match words.get(2..) {
            Some([val]) if matches!(val.to_ascii_lowercase().as_str(), "true" | "on") => {
                Some(Ok(ClusterCliCommand::SetReadOnly(true)))
            }
            Some([val]) if matches!(val.to_ascii_lowercase().as_str(), "false" | "off") => {
                Some(Ok(ClusterCliCommand::SetReadOnly(false)))
            }
            _ => Some(Err("usage: cluster read-only <true|false>".to_owned())),
        }
    } else if sub.eq_ignore_ascii_case("add-node") || sub.eq_ignore_ascii_case("add") {
        match words.get(2..) {
            Some([id_str, addr]) => match id_str.parse::<u64>().ok().filter(|n| *n > 0) {
                Some(id) if !addr.trim().is_empty() => Some(Ok(ClusterCliCommand::AddNode {
                    id,
                    address: (*addr).to_owned(),
                })),
                _ => Some(Err("usage: cluster add-node <node-id> <ip:port>".to_owned())),
            },
            _ => Some(Err("usage: cluster add-node <node-id> <ip:port>".to_owned())),
        }
    } else if sub.eq_ignore_ascii_case("remove-node") || sub.eq_ignore_ascii_case("remove") {
        match words.get(2..) {
            Some([id_str]) => match id_str.parse::<u64>().ok().filter(|n| *n > 0) {
                Some(id) => Some(Ok(ClusterCliCommand::RemoveNode { id })),
                None => Some(Err("usage: cluster remove-node <node-id>".to_owned())),
            },
            _ => Some(Err("usage: cluster remove-node <node-id>".to_owned())),
        }
    } else {
        Some(Err(
            "usage: cluster <transfer-leadership|read-only|add-node|remove-node> ...".to_owned(),
        ))
    }
}

fn command_reserved_configuration(lower: &str) -> bool {
    lower == "abort"
        || lower == "rebase"
        || lower == "revert"
        || lower.starts_with("revert ")
        || lower.starts_with("delete ")
        || lower.starts_with("copy ")
        || lower.starts_with("rename ")
        || lower.starts_with("insert ")
        || lower.starts_with("move ")
        || lower == "top"
        || lower == "validate"
        || lower == "commit check"
        || lower.starts_with("commit and-quit")
}

fn normalize_crlf_bytes(bytes: Vec<u8>, last_was_cr: &mut bool) -> Vec<u8> {
    let mut prev_cr = *last_was_cr;
    let mut extra = 0usize;
    for &b in &bytes {
        if b == b'\n' && !prev_cr {
            extra += 1;
        }
        prev_cr = b == b'\r';
    }
    if extra == 0 {
        *last_was_cr = prev_cr;
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len().saturating_add(extra));
    let mut prev_cr = *last_was_cr;
    for b in bytes {
        if b == b'\n' && !prev_cr {
            out.push(b'\r');
        }
        out.push(b);
        prev_cr = b == b'\r';
    }
    *last_was_cr = prev_cr;
    out
}

fn rendered_cli(tree: &nos_data::tree::DataTree, device: Option<&DeviceId>) -> String {
    fn render(view: nos_data::tree::NodeView<'_>, depth: usize, output: &mut Vec<String>) {
        let mut name = view.name().to_owned();
        if view.schema().kind() == NodeKind::List
            && let nos_data::path::Predicate::Keys(keys) = view.step().predicate
        {
            for (_, value) in keys {
                name.push(' ');
                name.push_str(&curly_word(&value));
            }
        }
        let mut line = format!("{}{}", " ".repeat(depth), name);
        if view.schema().kind() != NodeKind::List
            && let Some(value) = view.value()
            && *value != nos_data::value::DataValue::Empty
        {
            line.push(' ');
            line.push_str(&value.canonical_form());
        }
        output.push(line);
        let keys = if view.schema().kind() == NodeKind::List {
            view.schema()
                .keys()
                .iter()
                .map(|c| c.name())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        for child in view.children() {
            if keys.contains(&child.name()) {
                continue;
            }
            render(child, depth.saturating_add(1), output);
        }
        if view.schema().kind() == NodeKind::List {
            output.push(format!("{}!", " ".repeat(depth)));
        }
    }

    let mut lines = device
        .map(|id| vec![format!("devices device {id} config")])
        .unwrap_or_default();
    let roots = tree.roots();
    for (index, root) in roots.iter().enumerate() {
        render(*root, usize::from(device.is_some()), &mut lines);
        if index + 1 < roots.len() {
            lines.push("!".to_owned());
        }
    }
    lines.join("\r\n")
}

fn is_empty_commit_error(error: &crate::errors::NorthError) -> bool {
    match error {
        crate::errors::NorthError::Transaction(txn) => {
            matches!(txn.as_ref(), nos_txn::errors::TxnError::EmptyTransaction)
        }
        crate::errors::NorthError::Protocol { message, .. }
        | crate::errors::NorthError::Usage { message } => {
            let lower = message.to_ascii_lowercase();
            lower.contains("candidate contains no device configuration")
                || lower.contains("nothing to do")
                || lower.contains("empty transaction")
                || lower.contains("no modifications to commit")
        }
        _ => false,
    }
}

fn format_known_names(mut names: Vec<String>) -> String {
    names.sort();
    names.dedup();
    let truncated = names.len() > 10;
    names.truncate(10);
    let mut rendered = names.join(", ");
    if truncated {
        if !rendered.is_empty() {
            rendered.push_str(", ");
        }
        rendered.push('…');
    }
    rendered
}

fn cli_path_display(path: &nos_data::path::DataPath) -> String {
    let mut parts = Vec::new();
    for step in path.steps() {
        parts.push(step.name.clone());
        if let nos_data::path::Predicate::Keys(keys) = &step.predicate {
            for (_, val) in keys {
                parts.push(curly_word(val));
            }
        }
    }
    parts.join(" ")
}

fn schema_node_at<'a>(
    schema: &'a nos_yang::context::YangContext,
    path: &nos_data::path::DataPath,
) -> Option<nos_yang::schema::NodeSchema<'a>> {
    let mut s = String::new();
    for step in path.steps() {
        s.push('/');
        if let Some(m) = &step.module {
            s.push_str(m);
            s.push(':');
        }
        s.push_str(&step.name);
    }
    schema.node(&s).ok()
}

fn help_text_for_mode(mode: ModeCli) -> String {
    match mode {
        ModeCli::Operational => concat!(
            "Operational commands:\r\n",
            "  show, show running-config [| match <regex>] [| compare [running|rollback <n>]]\r\n",
            "  show devices list, show devices device <name> config\r\n",
            "  show commit list, show packages, terminal length <0..512>\r\n",
            "  services check-sync|re-deploy|get-modifications <point> <key>\r\n",
            "  devices device <name> sync-from|check-sync|compare-config\r\n",
            "  configure [exclusive|private], who, help, exit, quit, logout\r\n",
        )
        .to_owned(),
        ModeCli::Configuration => concat!(
            "Configuration commands:\r\n",
            "  show, show configuration [| compare [running|rollback <n>]], show configuration commit changes\r\n",
            "  do <operational-command>, terminal length <0..512>\r\n",
            "  set, no, load merge terminal, load replace terminal\r\n",
            "  validate, commit [comment <text>] [label <tag>] [dry-run [outformat cli|native|xml]]\r\n",
            "  rebase, rollback configuration <n> | id <commit>, revert, abort\r\n",
            "  top, up, end, exit, help\r\n",
        )
        .to_owned(),
    }
}

fn rendered_cli_changes(candidate: &str, running: &str) -> String {
    struct RunNode<'a> {
        indent: usize,
        trimmed: &'a str,
        keyword: &'a str,
        children: Vec<usize>,
    }

    struct CandNode<'a> {
        indent: usize,
        line: &'a str,
        keyword: &'a str,
        has_bang: bool,
        run_id: Option<usize>,
        retained: bool,
        parent: Option<usize>,
        children: Vec<usize>,
        deleted: Vec<(usize, &'a str)>,
    }

    // Intern each (parent_id, line) pair from `running` in O(N) so identical child lines
    // under different list entries are never falsely treated as unchanged.
    let mut device_header: Option<&str> = None;
    let mut run_nodes = vec![RunNode {
        indent: 0,
        trimmed: "",
        keyword: "",
        children: Vec::new(),
    }];
    let mut running_map = std::collections::HashMap::<(usize, &str), usize>::new();
    let mut run_stack = Vec::<(usize, usize)>::new();
    for line in running.lines() {
        if line.starts_with("devices device ") {
            if device_header.is_none() {
                device_header = Some(line);
            }
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "!" {
            while run_stack
                .last()
                .is_some_and(|(parent_indent, _)| *parent_indent >= indent)
            {
                run_stack.pop();
            }
            continue;
        }
        while run_stack
            .last()
            .is_some_and(|(parent_indent, _)| *parent_indent >= indent)
        {
            run_stack.pop();
        }
        let parent_id = run_stack.last().map_or(0, |(_, id)| *id);
        let rid = match running_map.get(&(parent_id, line)).copied() {
            Some(existing) => existing,
            None => {
                let keyword = trimmed.split_whitespace().next().unwrap_or("");
                let id = run_nodes.len();
                run_nodes.push(RunNode {
                    indent,
                    trimmed,
                    keyword,
                    children: Vec::new(),
                });
                run_nodes[parent_id].children.push(id);
                running_map.insert((parent_id, line), id);
                id
            }
        };
        run_stack.push((indent, rid));
    }

    let mut matched_run = vec![false; run_nodes.len()];
    matched_run[0] = true;
    let mut cand_nodes = vec![CandNode {
        indent: 0,
        line: "",
        keyword: "",
        has_bang: false,
        run_id: Some(0),
        retained: false,
        parent: None,
        children: Vec::new(),
        deleted: Vec::new(),
    }];
    let mut cand_stack = Vec::<(usize, usize)>::new();

    let mark_retained = |mut cid: usize, nodes: &mut [CandNode<'_>]| {
        loop {
            if nodes[cid].retained {
                break;
            }
            nodes[cid].retained = true;
            match nodes[cid].parent {
                Some(pid) => cid = pid,
                None => break,
            }
        }
    };

    for line in candidate.lines() {
        if line.starts_with("devices device ") {
            device_header = Some(line);
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "!" {
            while cand_stack
                .last()
                .is_some_and(|(parent_indent, _)| *parent_indent > indent)
            {
                cand_stack.pop();
            }
            if let Some((parent_indent, parent_cid)) = cand_stack.last().copied()
                && parent_indent == indent
            {
                cand_nodes[parent_cid].has_bang = true;
                cand_stack.pop();
            }
            continue;
        }
        while cand_stack
            .last()
            .is_some_and(|(parent_indent, _)| *parent_indent >= indent)
        {
            cand_stack.pop();
        }
        let parent_cid = cand_stack.last().map_or(0, |(_, cid)| *cid);
        let parent_rid = cand_nodes[parent_cid].run_id;
        let run_id = parent_rid.and_then(|prid| running_map.get(&(prid, line)).copied());
        if let Some(rid) = run_id {
            matched_run[rid] = true;
        }
        let keyword = trimmed.split_whitespace().next().unwrap_or("");
        let cid = cand_nodes.len();
        cand_nodes.push(CandNode {
            indent,
            line,
            keyword,
            has_bang: false,
            run_id,
            retained: false,
            parent: Some(parent_cid),
            children: Vec::new(),
            deleted: Vec::new(),
        });
        cand_nodes[parent_cid].children.push(cid);
        if run_id.is_none() {
            mark_retained(cid, &mut cand_nodes);
        }
        cand_stack.push((indent, cid));
    }

    // Detect deletions under any matched parent node (including virtual root 0).
    for cid in 0..cand_nodes.len() {
        let Some(rid) = cand_nodes[cid].run_id else {
            continue;
        };
        if !run_nodes[rid]
            .children
            .iter()
            .any(|&rc_id| !matched_run[rc_id])
        {
            continue;
        }
        let mut run_kw_counts = std::collections::HashMap::<&str, usize>::new();
        for &rc_id in &run_nodes[rid].children {
            *run_kw_counts.entry(run_nodes[rc_id].keyword).or_default() += 1;
        }
        let mut cand_kw_counts = std::collections::HashMap::<&str, (usize, bool)>::new();
        for &cc_id in &cand_nodes[cid].children {
            let cc = &cand_nodes[cc_id];
            let entry = cand_kw_counts.entry(cc.keyword).or_insert((0, false));
            entry.0 += 1;
            if cc.children.is_empty() && !cc.has_bang && cc.run_id.is_none() {
                entry.1 = true;
            }
        }
        let mut pending_deleted = Vec::new();
        for &rc_id in &run_nodes[rid].children {
            if matched_run[rc_id] {
                continue;
            }
            let rc = &run_nodes[rc_id];
            let replaced_single_leaf = rc.children.is_empty()
                && run_kw_counts.get(rc.keyword).copied() == Some(1)
                && cand_kw_counts.get(rc.keyword).copied() == Some((1, true));
            if !replaced_single_leaf {
                pending_deleted.push((rc.indent, rc.trimmed));
            }
        }
        if !pending_deleted.is_empty() {
            cand_nodes[cid].deleted = pending_deleted;
            mark_retained(cid, &mut cand_nodes);
        }
    }

    if !cand_nodes[0].retained {
        return String::new();
    }

    fn emit<'a>(cid: usize, nodes: &[CandNode<'a>], out: &mut Vec<String>) {
        let node = &nodes[cid];
        if cid != 0 {
            out.push(node.line.to_owned());
        }
        for (indent, trimmed) in &node.deleted {
            out.push(format!("{}no {}", " ".repeat(*indent), trimmed));
        }
        for &child_id in &node.children {
            if nodes[child_id].retained {
                emit(child_id, nodes, out);
            }
        }
        if cid != 0 && node.has_bang {
            out.push(format!("{}!", " ".repeat(node.indent)));
        }
    }

    let mut out = Vec::new();
    if let Some(header) = device_header {
        out.push(header.to_owned());
    }
    emit(0, &cand_nodes, &mut out);
    out.join("\r\n")
}

fn curly_word(value: &str) -> String {
    if value
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '{' | '}' | '[' | ']' | ';' | '"' | '#'))
    {
        format!("\"{value}\"")
    } else {
        value.to_owned()
    }
}

fn rendered_curly(tree: &nos_data::tree::DataTree) -> String {
    fn render(view: nos_data::tree::NodeView<'_>, depth: usize, lines: &mut Vec<String>) {
        let indent = " ".repeat(depth.saturating_mul(4));
        let kind = view.schema().kind();
        if matches!(kind, NodeKind::Container { .. } | NodeKind::List) {
            let mut header = format!("{indent}{}", view.name());
            if kind == NodeKind::List
                && let nos_data::path::Predicate::Keys(keys) = view.step().predicate
            {
                for (_, value) in keys {
                    header.push(' ');
                    header.push_str(&curly_word(&value));
                }
            }
            header.push_str(" {");
            lines.push(header);
            let key_names = if kind == NodeKind::List {
                view.schema()
                    .keys()
                    .iter()
                    .map(|key| key.name())
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            let children = view.children();
            let mut index = 0;
            while index < children.len() {
                let child = children[index];
                if key_names.contains(&child.name()) {
                    index += 1;
                    continue;
                }
                if child.schema().kind() == NodeKind::LeavesList {
                    let name = child.name().to_owned();
                    let mut values = Vec::new();
                    while index < children.len()
                        && children[index].name() == name
                        && children[index].schema().kind() == NodeKind::LeavesList
                    {
                        if let Some(value) = children[index].value() {
                            values.push(curly_word(&value.canonical_form()));
                        }
                        index += 1;
                    }
                    lines.push(format!(
                        "{}{} [{}]",
                        " ".repeat((depth + 1).saturating_mul(4)),
                        name,
                        values.join(" ")
                    ));
                } else {
                    render(child, depth + 1, lines);
                    index += 1;
                }
            }
            lines.push(format!("{indent}}}"));
        } else {
            let mut line = format!("{indent}{}", view.name());
            if let Some(value) = view.value()
                && *value != nos_data::value::DataValue::Empty
            {
                line.push(' ');
                line.push_str(&curly_word(&value.canonical_form()));
            }
            lines.push(line);
        }
    }
    let mut lines = Vec::new();
    for root in tree.roots() {
        render(root, 0, &mut lines);
    }
    lines.join("\r\n")
}

/// Computes `(cursor_row, cursor_col, end_row, pending_wrap)` for a line of `total_chars`
/// displayed starting at column 0 on a terminal of `width` columns (`0` = no wrapping).
fn line_geometry(
    width: usize,
    total_chars: usize,
    cursor_chars: usize,
) -> (usize, usize, usize, bool) {
    if width == 0 {
        return (0, cursor_chars, 0, false);
    }
    let end_row = if total_chars == 0 {
        0
    } else {
        (total_chars - 1) / width
    };
    let at_end = cursor_chars >= total_chars;
    let pending_wrap = at_end && total_chars > 0 && total_chars.is_multiple_of(width);
    let (cursor_row, cursor_col) = if pending_wrap {
        (end_row, width - 1)
    } else if at_end {
        (total_chars / width, total_chars % width)
    } else {
        (cursor_chars / width, cursor_chars % width)
    };
    (cursor_row, cursor_col, end_row, pending_wrap)
}

fn brace_depth(text: &str) -> i64 {
    let mut depth = 0i64;
    let mut quoted = false;
    let mut comment = false;
    let mut hash_comment = false;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\n' {
            hash_comment = false;
            continue;
        }
        if hash_comment {
            continue;
        }
        if comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                comment = false;
            }
            continue;
        }
        if quoted {
            if ch == '"' {
                quoted = false;
            }
            continue;
        }
        if ch == '"' {
            quoted = true;
        } else if ch == '#' {
            hash_comment = true;
        } else if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            comment = true;
        } else if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
        }
    }
    depth
}

/// Active candidate isolation mode for an interactive CLI configuration session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionConfigMode {
    /// Shared global `candidate` datastore (`configure`).
    #[default]
    Shared,
    /// Exclusive lock on `candidate` with automatic discard on exit/disconnect (`configure exclusive`).
    Exclusive,
    /// Session-isolated private candidate with 3-way rebase (`configure private`).
    Private,
}

struct PendingSecretPrompt {
    group: String,
    umap_user: Option<String>,
    kind: devices::AuthgroupSecretKind,
    pem_buffer: Vec<u8>,
}

impl Drop for PendingSecretPrompt {
    fn drop(&mut self) {
        self.pem_buffer.fill(0);
        std::hint::black_box(self.pem_buffer.as_slice());
        self.pem_buffer.clear();
    }
}

/// The session of a CLI user.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::cli_interactive::session::SessionCli;
///
/// # fn example(c: Arc<nos_north::tls::ListenersContext>, i: nos_north::tls::InfoSession) {
/// use nos_north::netconf_server::session::TerminalParameters;
/// let s = SessionCli::new_value(c, i, TerminalParameters::by_default());
/// assert_eq!(s.prompt(), "nos# ");
/// # }
/// ```
pub struct SessionCli {
    listeners_context: Arc<ListenersContext>,
    info: InfoSession,
    terminal: TerminalParameters,
    context: CliContext,
    config_mode: SessionConfigMode,
    configured_terminal_length: Option<u16>,
    previous_positions: Vec<Option<crate::tls::NorthboundTarget>>,
    line: String,
    cursor: usize,
    history_operational: Vec<String>,
    history_configuration: Vec<String>,
    index_history: Option<usize>,
    opened: bool,
    is_closed: bool,
    candidate_modified: std::sync::atomic::AtomicBool,
    inventory_pending: std::sync::Mutex<Waiting>,
    pagination: bool,
    next_pages: std::collections::VecDeque<String>,
    sequence_terminal: Vec<u8>,
    utf8_in_progress: Vec<u8>,
    paste_in_progress: bool,
    paste_start: Option<std::time::Instant>,
    paste_bytes: usize,
    paste_buffer: Option<String>,
    block_input: Option<String>,
    terminal_load: Option<(bool, String)>,
    secret_prompt: Option<PendingSecretPrompt>,
    rendered_cursor_row: usize,
    rendered_cursor_col: usize,
    rendered_end_row: usize,
    rendered_pending_wrap: bool,
    rendered_active: bool,
    last_output_cr: bool,
}

fn parse_commit_queue_command(
    line: &str,
) -> Option<Result<(crate::tls::CommitQueueOperation, crate::tls::AccessAction), String>> {
    let words = line.split_whitespace().collect::<Vec<_>>();
    if words.as_slice() == ["show", "devices", "commit-queue"]
        || words.as_slice() == ["show", "commit-queue"]
    {
        return Some(Ok((
            crate::tls::CommitQueueOperation::List,
            crate::tls::AccessAction::Read,
        )));
    }
    let rest = if words.first().copied() == Some("devices")
        && words.get(1).copied() == Some("commit-queue")
    {
        &words[2..]
    } else if words.first().copied() == Some("commit-queue") {
        &words[1..]
    } else {
        return None;
    };
    let parse_id = |text: &str| {
        text.parse::<u64>()
            .map_err(|_| "invalid commit queue item identifier".to_owned())
    };
    let parse_devices = |names: &[&str]| {
        names
            .iter()
            .map(|name| {
                nos_store::engine::DeviceId::new(name)
                    .map_err(|_| "invalid device identifier".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()
    };
    let write = crate::tls::AccessAction::Write;
    let result = match rest {
        ["queue-item", raw_id, "lock"] => parse_id(raw_id)
            .map(|id| (crate::tls::CommitQueueOperation::Lock(id), write)),
        ["queue-item", raw_id, "unlock"] => parse_id(raw_id)
            .map(|id| (crate::tls::CommitQueueOperation::Unlock(id), write)),
        ["queue-item", raw_id, "delete"] => parse_id(raw_id)
            .map(|id| (crate::tls::CommitQueueOperation::Delete(id), write)),
        ["queue-item", raw_id, "prune", devices @ ..] if !devices.is_empty() => {
            parse_id(raw_id).and_then(|id| {
                parse_devices(devices).map(|devices| {
                    (crate::tls::CommitQueueOperation::Prune { id, devices }, write)
                })
            })
        }
        ["queue-item", raw_id, "wait-until-completed"] => parse_id(raw_id).map(|id| {
            (
                crate::tls::CommitQueueOperation::Wait {
                    id,
                    timeout: std::time::Duration::from_secs(30),
                },
                write,
            )
        }),
        ["queue-item", raw_id, "wait-until-completed", seconds] => {
            parse_id(raw_id).and_then(|id| {
                seconds
                    .parse::<u64>()
                    .ok()
                    .filter(|seconds| (1..=86_400).contains(seconds))
                    .map(|seconds| {
                        (
                            crate::tls::CommitQueueOperation::Wait {
                                id,
                                timeout: std::time::Duration::from_secs(seconds),
                            },
                            write,
                        )
                    })
                    .ok_or_else(|| "timeout must be 1 to 86400 seconds".to_owned())
            })
        }
        ["clear"] => Ok((crate::tls::CommitQueueOperation::Clear, write)),
        ["purge", devices @ ..] | ["prune", devices @ ..] if !devices.is_empty() => {
            parse_devices(devices).map(|devices| {
                (crate::tls::CommitQueueOperation::Purge(devices), write)
            })
        }
        _ => Err("usage: devices commit-queue queue-item <id> lock|unlock|delete|prune <device...>|wait-until-completed [seconds]".to_owned()),
    };
    Some(result)
}

fn parse_service_command(
    line: &str,
    mode: ModeCli,
) -> Option<Result<crate::tls::ServiceRequest, String>> {
    if super::analysis::has_unquoted_pipe(line) {
        return None;
    }
    let words = super::analysis::lex_words(line).ok()?;
    let (had_do, tokens) = if mode == ModeCli::Configuration
        && words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("do"))
    {
        (true, &words[1..])
    } else {
        (false, &words[..])
    };
    if mode == ModeCli::Configuration && !had_do {
        return None;
    }
    if !tokens
        .first()
        .is_some_and(|word| word.eq_ignore_ascii_case("services"))
    {
        return None;
    }
    let Some(sub) = tokens.get(1) else {
        return Some(Err(
            "usage: services check-sync|re-deploy|un-deploy|get-modifications <service-point> <key>"
                .to_owned(),
        ));
    };
    let args = &tokens[2..];
    if sub.eq_ignore_ascii_case("check-sync") {
        return Some(match args {
            [point, key] => Ok(crate::tls::ServiceRequest::CheckSync {
                point: point.clone(),
                key: key.clone(),
            }),
            _ => Err("usage: services check-sync <service-point> <key>".to_owned()),
        });
    }
    if sub.eq_ignore_ascii_case("get-modifications") {
        return Some(match args {
            [point, key] => Ok(crate::tls::ServiceRequest::GetModifications {
                point: point.clone(),
                key: key.clone(),
            }),
            _ => Err("usage: services get-modifications <service-point> <key>".to_owned()),
        });
    }
    if sub.eq_ignore_ascii_case("re-deploy") {
        return Some(match args {
            [point, key] => Ok(crate::tls::ServiceRequest::Redeploy {
                point: point.clone(),
                key: key.clone(),
                dry_run: false,
            }),
            [point, key, flag] if flag.eq_ignore_ascii_case("dry-run") => {
                Ok(crate::tls::ServiceRequest::Redeploy {
                    point: point.clone(),
                    key: key.clone(),
                    dry_run: true,
                })
            }
            _ => Err("usage: services re-deploy <service-point> <key> [dry-run]".to_owned()),
        });
    }
    if sub.eq_ignore_ascii_case("un-deploy") {
        return Some(match args {
            [point, key] => Ok(crate::tls::ServiceRequest::Undeploy {
                point: point.clone(),
                key: key.clone(),
                dry_run: false,
            }),
            [point, key, flag] if flag.eq_ignore_ascii_case("dry-run") => {
                Ok(crate::tls::ServiceRequest::Undeploy {
                    point: point.clone(),
                    key: key.clone(),
                    dry_run: true,
                })
            }
            _ => Err("usage: services un-deploy <service-point> <key> [dry-run]".to_owned()),
        });
    }
    None
}

impl SessionCli {
    async fn complete_line(&self, line: &str) -> Vec<super::analysis::Proposal> {
        if !super::analysis::has_unquoted_pipe(line) {
            if let Some(props) = self.package_proposals(line).await {
                return props;
            }
            if let Some(props) = self.service_proposals(line) {
                return props;
            }
            if let Some(props) = self.equipment_proposals(line).await {
                return props;
            }
        }
        let schema = self.listeners_context.core.schema_server();
        let schema_device = match targeted_device(line, &self.context) {
            Ok(Some(id)) => self.listeners_context.core.schema_device(&id).await.ok(),
            _ => None,
        };
        complete_now(line, &self.context, &schema, schema_device.as_deref())
    }

    fn service_proposals(&self, line: &str) -> Option<Vec<super::analysis::Proposal>> {
        let help = line.trim_end().ends_with('?');
        let trailing_space = help || line.ends_with(char::is_whitespace);
        let clean = line.trim_end_matches('?');
        let words = clean.split_whitespace().collect::<Vec<_>>();
        let had_do = self.context.mode == ModeCli::Configuration
            && words
                .first()
                .is_some_and(|word| word.eq_ignore_ascii_case("do"));
        if self.context.mode == ModeCli::Configuration && !had_do {
            return None;
        }
        let start = usize::from(had_do);
        if !words
            .get(start)
            .is_some_and(|word| word.eq_ignore_ascii_case("services"))
        {
            return None;
        }
        if words.len() == start + 1 && !trailing_space {
            return None;
        }
        let services_target = crate::tls::NorthboundTarget::Server(
            nos_data::path::DataPath::parse("/tailf-ncs:services")
                .unwrap_or_else(|_| nos_data::path::DataPath::root()),
        );
        let may_write = self
            .listeners_context
            .core
            .authorize_may_write(&self.info.identity, &services_target)
            .is_ok();
        let rest = &words[start + 1..];
        if rest.is_empty() || (rest.len() == 1 && !trailing_space) {
            let prefix = if trailing_space { "" } else { rest[0] };
            let mut choices = vec!["check-sync", "get-modifications"];
            if may_write {
                choices.push("re-deploy");
                choices.push("un-deploy");
            }
            choices.sort_unstable();
            return Some(
                choices
                    .into_iter()
                    .filter(|w| w.starts_with(prefix))
                    .map(|text| super::analysis::Proposal {
                        text: text.to_owned(),
                        help: Some("Service Day-2 operation".to_owned()),
                        kind: super::analysis::ProposalKind::Command,
                    })
                    .collect(),
            );
        }
        let action = rest[0].to_ascii_lowercase();
        if !matches!(
            action.as_str(),
            "check-sync" | "get-modifications" | "re-deploy" | "un-deploy"
        ) {
            return None;
        }
        if rest.len() == 1 && trailing_space {
            return Some(vec![super::analysis::Proposal {
                text: "<service-point>".to_owned(),
                help: Some("Service point name".to_owned()),
                kind: super::analysis::ProposalKind::DataValue,
            }]);
        }
        if rest.len() == 2 && trailing_space {
            return Some(vec![super::analysis::Proposal {
                text: "<key>".to_owned(),
                help: Some("Service instance key".to_owned()),
                kind: super::analysis::ProposalKind::DataValue,
            }]);
        }
        if action == "re-deploy" || action == "un-deploy" {
            if rest.len() == 3 && trailing_space {
                return Some(vec![super::analysis::Proposal {
                    text: "dry-run".to_owned(),
                    help: Some("Preview modifications without committing".to_owned()),
                    kind: super::analysis::ProposalKind::Command,
                }]);
            }
            if rest.len() == 4 && !trailing_space && "dry-run".starts_with(rest[3]) {
                return Some(vec![super::analysis::Proposal {
                    text: "dry-run".to_owned(),
                    help: Some("Preview modifications without committing".to_owned()),
                    kind: super::analysis::ProposalKind::Command,
                }]);
            }
        }
        Some(Vec::new())
    }

    async fn package_proposals(&self, line: &str) -> Option<Vec<super::analysis::Proposal>> {
        let help = line.trim_end().ends_with('?');
        let trailing_space = line.ends_with(char::is_whitespace);
        let line = line.trim_end_matches('?').trim_end();
        let words = line.split_whitespace().collect::<Vec<_>>();
        let offset = usize::from(
            words
                .first()
                .is_some_and(|word| word.eq_ignore_ascii_case("do")),
        );
        if !words
            .get(offset)
            .is_some_and(|word| word.eq_ignore_ascii_case("show"))
        {
            return None;
        }
        let show = offset;
        if words.len() <= show + 1 {
            return None;
        }
        if words.len() == show + 2 && !trailing_space {
            // Let the generic `show` completer handle partial 2nd words (including `packages`).
            return None;
        }
        if !words[show + 1].eq_ignore_ascii_case("packages") {
            return None;
        }
        if words.len() == show + 2 && trailing_space {
            return Some(vec![super::analysis::Proposal {
                text: "package".to_owned(),
                help: Some("Package details".to_owned()),
                kind: super::analysis::ProposalKind::Command,
            }]);
        }
        if words.len() == show + 3 && !trailing_space && !help {
            return Some(
                ["package".to_owned()]
                    .into_iter()
                    .filter(|word| word.starts_with(words[show + 2]))
                    .map(|text| super::analysis::Proposal {
                        text,
                        help: Some("Package details".to_owned()),
                        kind: super::analysis::ProposalKind::Command,
                    })
                    .collect(),
            );
        }
        if words
            .get(show + 2)
            .is_some_and(|word| word.eq_ignore_ascii_case("package"))
        {
            let expecting_name = (words.len() == show + 3 && (trailing_space || help))
                || (words.len() == show + 4 && !trailing_space && !help);
            if !expecting_name {
                return Some(Vec::new());
            }
            let packages = self.listeners_context.core.packages_state().await.ok()?;
            let prefix = if help || trailing_space {
                ""
            } else {
                words.last().copied().unwrap_or("")
            };
            return Some(
                packages
                    .into_iter()
                    .map(|package| package.name)
                    .filter(|name| name.starts_with(prefix))
                    .map(|text| super::analysis::Proposal {
                        text,
                        help: Some("Loaded package".to_owned()),
                        kind: super::analysis::ProposalKind::DataValue,
                    })
                    .collect(),
            );
        }
        None
    }

    async fn equipment_proposals(&self, line: &str) -> Option<Vec<super::analysis::Proposal>> {
        let words = line.split_whitespace().collect::<Vec<_>>();
        let removal = words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("no"));
        let offset = usize::from(removal);
        if !words
            .iter()
            .take(7)
            .any(|word| word.eq_ignore_ascii_case("devices"))
        {
            return None;
        }
        let names = self
            .listeners_context
            .core
            .list_devices()
            .await
            .unwrap_or_default();
        let ned_ids = self
            .listeners_context
            .core
            .list_ned_ids()
            .await
            .unwrap_or_default();
        let target = words
            .get(offset + 2)
            .and_then(|name| nos_store::engine::DeviceId::new(name).ok())
            .map(|id| crate::tls::NorthboundTarget::Device {
                id,
                path: nos_data::path::DataPath::root(),
            })
            .unwrap_or_else(|| {
                crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root())
            });
        let permitted_writing = self
            .listeners_context
            .core
            .authorize(
                &self.info.identity,
                crate::tls::AccessAction::Write,
                &target,
            )
            .is_ok();
        super::devices::completer_equipements_with_ned_ids(
            line,
            self.context.mode,
            &names,
            &ned_ids,
            permitted_writing,
        )
    }

    /// New session in operational mode, for a session already
    /// registered in the `SessionRegistry` (`info`). Function written.
    ///
    /// ```no_run
    /// # fn example(c: std::sync::Arc<nos_north::tls::ListenersContext>, i: nos_north::tls::InfoSession) {
    /// use nos_north::netconf_server::session::TerminalParameters;
    /// let _ = nos_north::cli_interactive::session::SessionCli::new_value(c, i, TerminalParameters::by_default());
    /// # }
    /// ```
    pub fn new_value(
        listeners_context: Arc<ListenersContext>,
        info: InfoSession,
        terminal: TerminalParameters,
    ) -> SessionCli {
        SessionCli {
            listeners_context,
            info,
            terminal,
            context: CliContext::new(),
            config_mode: SessionConfigMode::Shared,
            configured_terminal_length: None,
            previous_positions: Vec::new(),
            line: String::new(),
            cursor: 0,
            history_operational: Vec::new(),
            history_configuration: Vec::new(),
            index_history: None,
            opened: false,
            is_closed: false,
            candidate_modified: std::sync::atomic::AtomicBool::new(false),
            inventory_pending: std::sync::Mutex::new(Waiting::default()),
            pagination: true,
            next_pages: std::collections::VecDeque::new(),
            sequence_terminal: Vec::new(),
            utf8_in_progress: Vec::new(),
            paste_in_progress: false,
            paste_start: None,
            paste_bytes: 0,
            paste_buffer: None,
            block_input: None,
            terminal_load: None,
            secret_prompt: None,
            rendered_cursor_row: 0,
            rendered_cursor_col: 0,
            rendered_end_row: 0,
            rendered_pending_wrap: false,
            rendered_active: false,
            last_output_cr: false,
        }
    }

    /// The current prompt: `nos# ` in operational mode,
    /// `nos(config)# ` in configuration mode. Function written.
    ///
    /// ```no_run
    /// # fn example(s: &nos_north::cli_interactive::session::SessionCli) {
    /// println!("{}", s.prompt());
    /// # }
    /// ```
    pub fn prompt(&self) -> String {
        let host = self.listeners_context.core.cli_host_name().unwrap_or("nos");
        if self.context.mode == ModeCli::Operational {
            return format!("{host}# ");
        }
        let tag = match self.config_mode {
            SessionConfigMode::Shared => "config",
            SessionConfigMode::Exclusive => "config-excl",
            SessionConfigMode::Private => "config-priv",
        };
        // The prompt names the node the user is in: the last step of the current path.
        let node = self
            .context
            .position
            .as_ref()
            .and_then(|p| p.path().last_step().map(|step| step.name.clone()));
        match node {
            Some(name) => format!("{host}({tag}-{name})# "),
            None => match self.context.position.as_ref() {
                Some(crate::tls::NorthboundTarget::Device { id, .. }) => {
                    format!("{host}({tag}-device-{id})# ")
                }
                _ => format!("{host}({tag})# "),
            },
        }
    }

    /// Returns the active candidate isolation mode of this CLI session.
    pub fn config_mode(&self) -> SessionConfigMode {
        self.config_mode
    }

    fn load_prompt(&self) -> String {
        let host = self.listeners_context.core.cli_host_name().unwrap_or("nos");
        format!("{host}(config-load)# ")
    }

    /// Bytes to write at opening: banner and prompt. Body: WP419.
    ///
    /// ```no_run
    /// # fn example(s: &mut nos_north::cli_interactive::session::SessionCli) {
    /// let bytes = s.opening_bytes();
    /// assert!(!bytes.is_empty());
    /// # }
    /// ```
    pub fn opening_bytes(&mut self) -> Vec<u8> {
        let bytes = if self.opened {
            self.prompt().into_bytes()
        } else {
            self.opened = true;
            format!("NOS CLI\r\n{}", self.prompt()).into_bytes()
        };
        self.set_rendered_prompt();
        normalize_crlf_bytes(bytes, &mut self.last_output_cr)
    }

    /// Processes received bytes: line editing, then complete commands. Returns the
    /// bytes to write and the closing indication. A line longer than `message_max_size` bytes is
    /// refused with a message, without closing the session. Body: WP419.
    ///
    /// ```no_run
    /// # async fn example(s: &mut nos_north::cli_interactive::session::SessionCli) {
    /// let output = s.receive_bytes(b"configure\r").await;
    /// assert!(!output.close);
    /// # }
    /// ```
    pub async fn receive_bytes(&mut self, bytes: &[u8]) -> SessionOutput {
        self.receive_bytes_inner(bytes, None).await
    }

    async fn receive_bytes_inner(
        &mut self,
        bytes: &[u8],
        incremental: Option<&tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    ) -> SessionOutput {
        if self.is_closed {
            return SessionOutput {
                bytes: Vec::new(),
                close: true,
            };
        }
        if !self.opened {
            let _ = self.opening_bytes();
        }
        let mut out = Vec::new();
        if self.paste_in_progress
            && self
                .paste_start
                .is_some_and(|start| start.elapsed() > PASTE_DURATION_MAX)
        {
            self.paste_in_progress = false;
            self.paste_start = None;
            self.paste_bytes = 0;
            self.paste_buffer = None;
        }
        let max = self
            .listeners_context
            .limits
            .message_max_size
            .min(1_048_576);
        let mut line_to_redraw = false;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if !self.sequence_terminal.is_empty() {
                self.sequence_terminal.push(b);
                if self.sequence_terminal.len() == 2 {
                    if self.sequence_terminal[1] == b'[' || self.sequence_terminal[1] == b'O' {
                        i += 1;
                        continue;
                    }
                    let esc_second = self.sequence_terminal[1];
                    self.sequence_terminal.clear();
                    if !self.paste_in_progress {
                        match esc_second {
                            0x7f | 0x08 => {
                                if self.delete_previous_word() {
                                    line_to_redraw = true;
                                }
                                i += 1;
                                continue;
                            }
                            b'b' | b'B' => {
                                let target = self.previous_word(self.cursor);
                                self.set_cursor_position(target, &mut out, line_to_redraw);
                                i += 1;
                                continue;
                            }
                            b'f' | b'F' => {
                                let target = self.next_word(self.cursor);
                                self.set_cursor_position(target, &mut out, line_to_redraw);
                                i += 1;
                                continue;
                            }
                            b'd' | b'D' => {
                                if self.delete_next_word() {
                                    line_to_redraw = true;
                                }
                                i += 1;
                                continue;
                            }
                            _ => {}
                        }
                    }
                    // A lone ESC does not consume the next byte: it is handled normally.
                }
                if !self.sequence_terminal.is_empty() {
                    if b < 0x20 {
                        self.sequence_terminal.clear();
                    } else {
                        i += 1;
                        let prefix = self.sequence_terminal[1];
                        if prefix == b'O' {
                            if self.sequence_terminal.len() == 3 {
                                match self.sequence_terminal[2] {
                                    b'A' => {
                                        if self.recall_history(true) {
                                            line_to_redraw = true;
                                        }
                                    }
                                    b'B' => {
                                        if self.recall_history(false) {
                                            line_to_redraw = true;
                                        }
                                    }
                                    b'C' => {
                                        let target = self.next_character(self.cursor);
                                        self.set_cursor_position(target, &mut out, line_to_redraw);
                                    }
                                    b'D' => {
                                        let target = self.previous_character(self.cursor);
                                        self.set_cursor_position(target, &mut out, line_to_redraw);
                                    }
                                    b'H' => {
                                        self.set_cursor_position(0, &mut out, line_to_redraw);
                                    }
                                    b'F' => {
                                        let end = self.line.len();
                                        self.set_cursor_position(end, &mut out, line_to_redraw);
                                    }
                                    _ => {}
                                }
                                self.sequence_terminal.clear();
                            }
                            continue;
                        }
                        if prefix == b'[' {
                            let last = *self.sequence_terminal.last().unwrap_or(&0);
                            if (0x40..=0x7e).contains(&last) {
                                if self.sequence_terminal == b"\x1b[200~" {
                                    self.paste_in_progress = true;
                                    self.paste_start = Some(std::time::Instant::now());
                                    self.paste_bytes = 0;
                                    self.paste_buffer = Some(String::new());
                                } else if self.sequence_terminal == b"\x1b[201~" {
                                    self.paste_in_progress = false;
                                    self.paste_start = None;
                                    self.paste_bytes = 0;
                                    if let Some(payload) = self.paste_buffer.take() {
                                        let mut payload = payload;
                                        if !self.line.is_empty() {
                                            if !payload.is_empty() {
                                                payload.push('\n');
                                            }
                                            payload.push_str(&self.line);
                                            self.line.clear();
                                            self.cursor = 0;
                                        }
                                        self.reset_rendered_state();
                                        if self.secret_prompt.is_some() {
                                            for raw_line in payload.lines() {
                                                let resp = self
                                                    .consume_secret_prompt_line(raw_line.to_owned())
                                                    .await;
                                                out.extend_from_slice(resp.as_bytes());
                                                if self.secret_prompt.is_none() {
                                                    break;
                                                }
                                            }
                                            let mut wipe = payload.into_bytes();
                                            wipe.fill(0);
                                            std::hint::black_box(wipe.as_slice());
                                            if !self.is_closed {
                                                out.extend_from_slice(
                                                    self.active_prompt().as_bytes(),
                                                );
                                                self.set_rendered_prompt();
                                            }
                                            continue;
                                        }
                                        let block_style = payload.contains('{')
                                            || payload.contains('}')
                                            || payload.lines().any(|line| {
                                                line.trim() == "!"
                                                    || line.starts_with(' ')
                                                    || line.starts_with('\t')
                                            });
                                        if block_style
                                            && self.context.mode == ModeCli::Configuration
                                        {
                                            let (response, close) =
                                                self.apply_block(&payload, false).await;
                                            out.extend_from_slice(response.as_bytes());
                                            self.is_closed |= close;
                                        } else {
                                            for command in payload
                                                .lines()
                                                .filter(|line| !line.trim().is_empty())
                                            {
                                                let (response, close) = self.execute(command).await;
                                                out.extend_from_slice(response.as_bytes());
                                                self.is_closed |= close;
                                                if close {
                                                    break;
                                                }
                                            }
                                        }
                                        if !self.is_closed {
                                            out.extend_from_slice(self.prompt().as_bytes());
                                            self.set_rendered_prompt();
                                        }
                                    }
                                } else {
                                    let seq = std::mem::take(&mut self.sequence_terminal);
                                    match seq.as_slice() {
                                        b"\x1b[D" => {
                                            let target = self.previous_character(self.cursor);
                                            self.set_cursor_position(
                                                target,
                                                &mut out,
                                                line_to_redraw,
                                            );
                                        }
                                        b"\x1b[C" => {
                                            let target = self.next_character(self.cursor);
                                            self.set_cursor_position(
                                                target,
                                                &mut out,
                                                line_to_redraw,
                                            );
                                        }
                                        b"\x1b[A" => {
                                            if self.recall_history(true) {
                                                line_to_redraw = true;
                                            }
                                        }
                                        b"\x1b[B" => {
                                            if self.recall_history(false) {
                                                line_to_redraw = true;
                                            }
                                        }
                                        b"\x1b[H" | b"\x1b[1~" | b"\x1b[7~" => {
                                            self.set_cursor_position(0, &mut out, line_to_redraw);
                                        }
                                        b"\x1b[F" | b"\x1b[4~" | b"\x1b[8~" => {
                                            let end = self.line.len();
                                            self.set_cursor_position(end, &mut out, line_to_redraw);
                                        }
                                        b"\x1b[3~" => {
                                            if self.delete_char_under_cursor() {
                                                line_to_redraw = true;
                                            }
                                        }
                                        b"\x1b[1;5D" | b"\x1b[5D" | b"\x1b[1;3D" => {
                                            let target = self.previous_word(self.cursor);
                                            self.set_cursor_position(
                                                target,
                                                &mut out,
                                                line_to_redraw,
                                            );
                                        }
                                        b"\x1b[1;5C" | b"\x1b[5C" | b"\x1b[1;3C" => {
                                            let target = self.next_word(self.cursor);
                                            self.set_cursor_position(
                                                target,
                                                &mut out,
                                                line_to_redraw,
                                            );
                                        }
                                        b"\x1b[127;5u" | b"\x1b[127;3u" | b"\x1b[8;5u"
                                        | b"\x1b[8;3u" | b"\x1b[8;5~"
                                            if self.delete_previous_word() =>
                                        {
                                            line_to_redraw = true;
                                        }
                                        _ => {}
                                    }
                                }
                                self.sequence_terminal.clear();
                            } else if self.sequence_terminal.len() >= ESCAPE_MAX {
                                self.sequence_terminal.clear();
                            }
                            continue;
                        }
                    }
                }
            }
            if b == 0x1b {
                if !self.utf8_in_progress.is_empty() {
                    self.utf8_in_progress.clear();
                    out.extend_from_slice("\r\nError: incomplete UTF-8 sequence\r\n".as_bytes());
                }
                self.sequence_terminal.push(b);
                i += 1;
                continue;
            }
            if self.paste_in_progress {
                self.paste_bytes = self.paste_bytes.saturating_add(1);
                if self.paste_bytes > PASTE_BYTES_MAX {
                    self.paste_in_progress = false;
                    self.paste_start = None;
                    out.extend_from_slice(b"\r\nError: paste too large\r\n");
                }
            }
            if !self.next_pages.is_empty() && b != b' ' && !matches!(b, b'\r' | b'\n') {
                self.next_pages.clear();
                if b == b'q' || b == b'Q' {
                    i += 1;
                    continue;
                }
            }
            if !self.utf8_in_progress.is_empty() && b.is_ascii() {
                self.utf8_in_progress.clear();
                out.extend_from_slice("\r\nError: incomplete UTF-8 sequence\r\n".as_bytes());
            }
            if !self.utf8_in_progress.is_empty() || !b.is_ascii() {
                self.utf8_in_progress.push(b);
                i += 1;
                match std::str::from_utf8(&self.utf8_in_progress) {
                    Ok(text) => {
                        let text = text.to_owned();
                        if self.line.len().saturating_add(text.len()) <= max {
                            self.insert(&text);
                            line_to_redraw = true;
                        } else {
                            self.utf8_in_progress.clear();
                            self.line.clear();
                            self.cursor = 0;
                            self.reset_rendered_state();
                            out.extend_from_slice(b"\r\nError: line too long (limit reached)\r\n");
                            continue;
                        }
                        self.utf8_in_progress.clear();
                    }
                    Err(e) if e.error_len().is_none() && self.utf8_in_progress.len() < 4 => {}
                    Err(_) => {
                        self.utf8_in_progress.clear();
                        out.extend_from_slice("\r\nError: invalid UTF-8 sequence\r\n".as_bytes());
                    }
                }
                continue;
            }
            match b {
                b'\r' | b'\n' => {
                    if line_to_redraw && !self.paste_in_progress {
                        self.redraw(&mut out);
                    }
                    line_to_redraw = false;
                    if b == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    self.finish_line_for_output(&mut out);
                    out.extend_from_slice(b"\r\n");
                    if let Some(incremental) = incremental
                        && !self.paste_in_progress
                        && self.terminal_load.is_none()
                    {
                        let pending = std::mem::take(&mut out);
                        if !pending.is_empty() {
                            let normalized =
                                normalize_crlf_bytes(pending, &mut self.last_output_cr);
                            let _ = incremental.send(normalized);
                        }
                    }
                    let line = std::mem::take(&mut self.line);
                    self.cursor = 0;
                    self.index_history = None;
                    if self.secret_prompt.is_some() {
                        let response = self.consume_secret_prompt_line(line).await;
                        out.extend_from_slice(response.as_bytes());
                        if !self.is_closed && !self.paste_in_progress {
                            out.extend_from_slice(self.active_prompt().as_bytes());
                            self.set_rendered_prompt();
                        }
                        i += 1;
                        continue;
                    }
                    if self.terminal_load.as_ref().is_some_and(|(_, content)| {
                        content.len().saturating_add(line.len()).saturating_add(1) > PASTE_BYTES_MAX
                    }) {
                        self.terminal_load = None;
                        out.extend_from_slice(b"Error: load input too large\r\n");
                        i += 1;
                        continue;
                    }
                    if let Some((_, content)) = &mut self.terminal_load {
                        if !content.is_empty() {
                            content.push('\n');
                        }
                        content.push_str(&line);
                        if !self.paste_in_progress {
                            out.extend_from_slice(self.load_prompt().as_bytes());
                            self.set_rendered_prompt();
                        }
                        i += 1;
                        continue;
                    }
                    if self.paste_in_progress
                        && self.paste_buffer.as_deref() == Some("")
                        && line.eq_ignore_ascii_case("configure")
                    {
                        self.paste_in_progress = false;
                        self.paste_start = None;
                        self.paste_bytes = 0;
                        self.paste_buffer = None;
                        let (response, close) = self.execute(&line).await;
                        out.extend_from_slice(response.as_bytes());
                        self.is_closed |= close;
                        if !self.is_closed {
                            out.extend_from_slice(self.prompt().as_bytes());
                            self.set_rendered_prompt();
                        }
                        i += 1;
                        continue;
                    }
                    if self.paste_in_progress
                        && let Some(content) = &mut self.paste_buffer
                    {
                        if !content.is_empty() {
                            content.push('\n');
                        }
                        content.push_str(&line);
                        if content.len() > PASTE_BYTES_MAX {
                            self.paste_buffer = None;
                            self.paste_in_progress = false;
                            self.paste_start = None;
                            self.paste_bytes = 0;
                            out.extend_from_slice(b"Error: paste too large\r\n");
                        }
                        i += 1;
                        continue;
                    }
                    if !line.trim().is_empty() {
                        let ignore_history = matches!(
                            line.trim().to_ascii_lowercase().as_str(),
                            "exit" | "top" | "up" | "end"
                        );
                        let contains_secret =
                            self.line_contains_secret(&line) || devices::line_sensitive(&line);
                        let history_log = if self.context.mode == ModeCli::Operational {
                            &mut self.history_operational
                        } else {
                            &mut self.history_configuration
                        };
                        if !ignore_history && !contains_secret {
                            let memory = if line.len() > HISTORY_LINE_MAX {
                                let max_prefix = HISTORY_LINE_MAX.saturating_sub('…'.len_utf8());
                                let end = (0..=max_prefix)
                                    .rev()
                                    .find(|i| line.is_char_boundary(*i))
                                    .unwrap_or(0);
                                format!("{}…", &line[..end])
                            } else {
                                line.clone()
                            };
                            if history_log.last() != Some(&memory) {
                                history_log.push(memory);
                            }
                            if history_log.len() > HISTORY_MAX {
                                history_log.remove(0);
                            }
                        }
                        let (response, close) = if self.block_input.is_some()
                            || self.context.mode == ModeCli::Configuration
                                && (line.contains('{') || line.contains('}'))
                        {
                            if self.block_input.as_ref().is_some_and(|buffer| {
                                buffer.len().saturating_add(line.len()).saturating_add(1)
                                    > PASTE_BYTES_MAX
                            }) {
                                self.block_input = None;
                                out.extend_from_slice(b"Error: configuration block too large\r\n");
                                i += 1;
                                continue;
                            }
                            let buffer = self.block_input.get_or_insert_with(String::new);
                            if !buffer.is_empty() {
                                buffer.push('\n');
                            }
                            buffer.push_str(&line);
                            let depth = brace_depth(buffer);
                            if depth > 0 {
                                (String::new(), false)
                            } else {
                                let block = self.block_input.take().unwrap_or_default();
                                self.apply_block(&block, false).await
                            }
                        } else {
                            self.execute(&line).await
                        };
                        out.extend_from_slice(response.as_bytes());
                        self.is_closed |= close;
                    }
                    if !self.is_closed && self.terminal_load.is_none() {
                        if self.secret_prompt.is_some() {
                            if !self.paste_in_progress {
                                out.extend_from_slice(self.active_prompt().as_bytes());
                                self.set_rendered_prompt();
                            }
                        } else if self.block_input.is_some() {
                            if !self.paste_in_progress {
                                out.extend_from_slice(b"> ");
                                self.set_rendered_prompt();
                            }
                        } else {
                            out.extend_from_slice(self.prompt().as_bytes());
                            self.set_rendered_prompt();
                        }
                    }
                }
                0x03 => {
                    self.finish_line_for_output(&mut out);
                    self.line.clear();
                    self.cursor = 0;
                    self.index_history = None;
                    self.next_pages.clear();
                    self.paste_in_progress = false;
                    self.paste_start = None;
                    self.paste_bytes = 0;
                    self.paste_buffer = None;
                    self.block_input = None;
                    self.terminal_load = None;
                    self.secret_prompt = None;
                    line_to_redraw = false;
                    out.extend_from_slice(b"\r\n");
                }
                0x04 if self.line.is_empty() => {
                    self.finish_line_for_output(&mut out);
                    if let Some((replace, content)) = self.terminal_load.take() {
                        let (response, _) = self.apply_block(&content, replace).await;
                        out.extend_from_slice(response.as_bytes());
                        out.extend_from_slice(self.prompt().as_bytes());
                        self.set_rendered_prompt();
                    } else {
                        out.extend_from_slice(self.close().await.as_bytes());
                        self.is_closed = true;
                    }
                }
                0x04 => {
                    if self.delete_char_under_cursor() {
                        line_to_redraw = true;
                    }
                }
                0x1a => {
                    self.finish_line_for_output(&mut out);
                    out.extend_from_slice(b"\r\n");
                    if self.context.mode == ModeCli::Configuration {
                        let leave_msg = self.leave_configuration(false).await;
                        out.extend_from_slice(leave_msg.as_bytes());
                    } else {
                        self.context.position = None;
                        self.previous_positions.clear();
                        self.index_history = None;
                    }
                    line_to_redraw = false;
                }
                0x10 => {
                    if self.recall_history(true) {
                        line_to_redraw = true;
                    }
                }
                0x0e => {
                    if self.recall_history(false) {
                        line_to_redraw = true;
                    }
                }
                0x01 => self.set_cursor_position(0, &mut out, line_to_redraw),
                0x02 => {
                    let target = self.previous_character(self.cursor);
                    self.set_cursor_position(target, &mut out, line_to_redraw);
                }
                0x05 => {
                    let end = self.line.len();
                    self.set_cursor_position(end, &mut out, line_to_redraw);
                }
                0x06 => {
                    let target = self.next_character(self.cursor);
                    self.set_cursor_position(target, &mut out, line_to_redraw);
                }
                0x0b => {
                    if self.cursor < self.line.len() {
                        self.line.truncate(self.cursor);
                        self.index_history = None;
                        line_to_redraw = true;
                    }
                }
                0x0c => {
                    out.extend_from_slice(b"\x1b[2J\x1b[H");
                    self.reset_rendered_state();
                    self.redraw(&mut out);
                    line_to_redraw = false;
                }
                0x15 => {
                    self.index_history = None;
                    if self.cursor > 0 {
                        self.line.drain(..self.cursor);
                        self.cursor = 0;
                        line_to_redraw = true;
                    }
                }
                0x17 | 0x08 => {
                    if self.delete_previous_word() {
                        line_to_redraw = true;
                    }
                }
                0x7f => {
                    if self.cursor > 0 {
                        let p = self.previous_character(self.cursor);
                        self.line.replace_range(p..self.cursor, "");
                        self.cursor = p;
                        line_to_redraw = true;
                    }
                }
                b'\t' => {
                    if self.secret_prompt.is_some() {
                        i += 1;
                        continue;
                    }
                    let line = &self.line[..self.cursor];
                    let props = self.complete_line(line).await;
                    let word_start = self.line[..self.cursor]
                        .char_indices()
                        .rfind(|(_, ch)| ch.is_whitespace())
                        .map_or(0, |(idx, ch)| idx + ch.len_utf8());
                    let path_prefix = self.line[word_start..self.cursor].to_owned();
                    // Placeholders such as `<key>` are hints, never text to insert.
                    let words = props
                        .iter()
                        .map(|p| p.text.as_str())
                        .filter(|text| !text.starts_with('<') && text.starts_with(&path_prefix))
                        .collect::<Vec<_>>();
                    if let [only] = words.as_slice() {
                        let completion = format!("{} ", &only[path_prefix.len()..]);
                        self.insert(&completion);
                    } else if words.len() > 1 {
                        let common = common_prefix(&words);
                        if common.len() > path_prefix.len() {
                            let suffix = common[path_prefix.len()..].to_owned();
                            self.insert(&suffix);
                        } else {
                            if line_to_redraw && !self.paste_in_progress {
                                self.redraw(&mut out);
                            }
                            self.finish_line_for_output(&mut out);
                            out.extend_from_slice(b"\r\n");
                            for word in &words {
                                out.extend_from_slice(word.as_bytes());
                                out.extend_from_slice(b"  ");
                            }
                            out.extend_from_slice(b"\r\n");
                        }
                    }
                    line_to_redraw = true;
                }
                b'?' => {
                    if self.secret_prompt.is_some() {
                        if self.line.len() < max {
                            self.insert("?");
                        }
                        i += 1;
                        continue;
                    }
                    let line = &self.line[..self.cursor];
                    let proposals = self.complete_line(line).await;
                    if !proposals.is_empty() {
                        if line_to_redraw && !self.paste_in_progress {
                            self.redraw(&mut out);
                        }
                        self.finish_line_for_output(&mut out);
                        out.extend_from_slice(b"\r\n");
                        for proposal in proposals {
                            out.extend_from_slice(proposal.text.as_bytes());
                            out.extend_from_slice(b"  ");
                        }
                        out.extend_from_slice(b"\r\n");
                    }
                    self.redraw(&mut out);
                    line_to_redraw = false;
                }
                b' ' if !self.next_pages.is_empty() => {
                    if let Some(page) = self.next_pages.pop_front() {
                        out.extend_from_slice(page.as_bytes());
                        if !self.next_pages.is_empty() {
                            out.extend_from_slice(b"--More--");
                        }
                    }
                }
                b if b.is_ascii_graphic() || b == b' ' => {
                    if self.line.len() >= max {
                        self.finish_line_for_output(&mut out);
                        out.extend_from_slice(b"\r\nError: line too long (limit reached)\r\n");
                        self.line.clear();
                        self.cursor = 0;
                        line_to_redraw = false;
                    } else {
                        let c = char::from(b);
                        self.insert(&c.to_string());
                        line_to_redraw = true;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if line_to_redraw && !self.paste_in_progress {
            self.redraw(&mut out);
        }
        SessionOutput {
            bytes: normalize_crlf_bytes(out, &mut self.last_output_cr),
            close: self.is_closed,
        }
    }

    fn active_prompt(&self) -> String {
        if let Some(secret) = &self.secret_prompt {
            match secret.kind {
                devices::AuthgroupSecretKind::RemotePassword => {
                    "Enter remote password: ".to_owned()
                }
                devices::AuthgroupSecretKind::SshPrivateKey if secret.pem_buffer.is_empty() => {
                    "Paste SSH private key (finish with empty line): ".to_owned()
                }
                devices::AuthgroupSecretKind::SshPrivateKey => "... ".to_owned(),
            }
        } else if self.terminal_load.is_some() {
            self.load_prompt()
        } else if self.block_input.is_some() {
            "> ".to_owned()
        } else {
            self.prompt()
        }
    }

    fn is_secret_line(&self) -> bool {
        self.secret_prompt.is_some()
            || self.line_contains_secret(&self.line)
            || devices::line_sensitive(&self.line)
    }

    fn reset_rendered_state(&mut self) {
        self.rendered_cursor_row = 0;
        self.rendered_cursor_col = 0;
        self.rendered_end_row = 0;
        self.rendered_pending_wrap = false;
        self.rendered_active = false;
    }

    fn set_rendered_prompt(&mut self) {
        let prompt_len = self.active_prompt().chars().count();
        let width = usize::from(self.terminal.columns);
        let (row, col, end_row, pending_wrap) = line_geometry(width, prompt_len, prompt_len);
        self.rendered_cursor_row = row;
        self.rendered_cursor_col = col;
        self.rendered_end_row = end_row;
        self.rendered_pending_wrap = pending_wrap;
        self.rendered_active = true;
    }

    fn recompute_rendered_geometry(&mut self) {
        if !self.rendered_active {
            return;
        }
        let prompt_len = self.active_prompt().chars().count();
        let (total_chars, cursor_chars) = if self.is_secret_line() {
            (prompt_len, prompt_len)
        } else {
            (
                prompt_len.saturating_add(self.line.chars().count()),
                prompt_len.saturating_add(self.line[..self.cursor].chars().count()),
            )
        };
        let width = usize::from(self.terminal.columns);
        let (row, col, end_row, pending_wrap) = line_geometry(width, total_chars, cursor_chars);
        self.rendered_cursor_row = row;
        self.rendered_cursor_col = col;
        self.rendered_end_row = end_row;
        self.rendered_pending_wrap = pending_wrap;
    }

    fn finish_line_for_output(&mut self, out: &mut Vec<u8>) {
        if self.rendered_active && self.rendered_cursor_row < self.rendered_end_row {
            let down = self.rendered_end_row - self.rendered_cursor_row;
            out.extend_from_slice(format!("\x1b[{down}B").as_bytes());
        }
        self.reset_rendered_state();
    }

    fn set_cursor_position(&mut self, target: usize, out: &mut Vec<u8>, pending_redraw: bool) {
        if target == self.cursor {
            return;
        }
        self.cursor = target;
        if pending_redraw || self.paste_in_progress || self.is_secret_line() {
            return;
        }
        let prompt_len = self.active_prompt().chars().count();
        let total_chars = prompt_len.saturating_add(self.line.chars().count());
        let target_chars = prompt_len.saturating_add(self.line[..self.cursor].chars().count());
        let width = usize::from(self.terminal.columns);
        let (new_row, new_col, new_end_row, _) = line_geometry(width, total_chars, target_chars);
        let old_row = self.rendered_cursor_row;
        let old_col = self.rendered_cursor_col;
        if !self.rendered_pending_wrap && old_row == new_row {
            if new_col + 1 == old_col {
                out.extend_from_slice(b"\x1b[D");
            } else if new_col == old_col + 1 {
                out.extend_from_slice(b"\x1b[C");
            } else if new_col < old_col {
                let delta = old_col - new_col;
                out.extend_from_slice(format!("\x1b[{delta}D").as_bytes());
            } else if new_col > old_col {
                let delta = new_col - old_col;
                out.extend_from_slice(format!("\x1b[{delta}C").as_bytes());
            }
        } else {
            out.push(b'\r');
            if new_row < old_row {
                let up = old_row - new_row;
                out.extend_from_slice(format!("\x1b[{up}A").as_bytes());
            } else if new_row > old_row {
                let down = new_row - old_row;
                out.extend_from_slice(format!("\x1b[{down}B").as_bytes());
            }
            if new_col > 0 {
                out.extend_from_slice(format!("\x1b[{new_col}C").as_bytes());
            }
        }
        self.rendered_cursor_row = new_row;
        self.rendered_cursor_col = new_col;
        self.rendered_end_row = new_end_row;
        self.rendered_pending_wrap = false;
        self.rendered_active = true;
    }

    fn previous_character(&self, pos: usize) -> usize {
        self.line[..pos]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i)
    }

    fn previous_word(&self, mut pos: usize) -> usize {
        while pos > 0 && self.line[..pos].ends_with(char::is_whitespace) {
            pos = self.previous_character(pos);
        }
        while pos > 0 && !self.line[..pos].ends_with(char::is_whitespace) {
            pos = self.previous_character(pos);
        }
        pos
    }

    fn next_word(&self, mut pos: usize) -> usize {
        while pos < self.line.len() && self.line[pos..].starts_with(char::is_whitespace) {
            pos = self.next_character(pos);
        }
        while pos < self.line.len() && !self.line[pos..].starts_with(char::is_whitespace) {
            pos = self.next_character(pos);
        }
        pos
    }

    fn delete_previous_word(&mut self) -> bool {
        let word_end = self.cursor;
        let word_start = self.previous_word(word_end);
        if word_start == word_end {
            return false;
        }
        self.line.replace_range(word_start..word_end, "");
        self.cursor = word_start;
        true
    }

    fn delete_next_word(&mut self) -> bool {
        let word_start = self.cursor;
        let word_end = self.next_word(word_start);
        if word_end == word_start {
            return false;
        }
        self.line.replace_range(word_start..word_end, "");
        true
    }

    fn delete_char_under_cursor(&mut self) -> bool {
        if self.cursor >= self.line.len() {
            return false;
        }
        let next = self.next_character(self.cursor);
        self.line.replace_range(self.cursor..next, "");
        true
    }

    fn redraw(&mut self, out: &mut Vec<u8>) {
        // Return to column 0 of the first screen row occupied by the current logical line.
        out.push(b'\r');
        if self.rendered_active && self.rendered_cursor_row > 0 {
            let up = self.rendered_cursor_row;
            out.extend_from_slice(format!("\x1b[{up}A").as_bytes());
        }
        let prompt = self.active_prompt();
        let secret = self.is_secret_line();
        let prompt_len = prompt.chars().count();
        let (total_chars, cursor_chars) = if secret {
            (prompt_len, prompt_len)
        } else {
            (
                prompt_len.saturating_add(self.line.chars().count()),
                prompt_len.saturating_add(self.line[..self.cursor].chars().count()),
            )
        };
        let width = usize::from(self.terminal.columns);
        let (end_row, _, _, end_pending_wrap) = line_geometry(width, total_chars, total_chars);
        // When the new line ends on an exact multiple of the terminal width (`xenl` pending wrap),
        // emitting ESC[J *after* writing would erase the last character under the cursor; clear first.
        if end_pending_wrap {
            out.extend_from_slice(b"\x1b[J");
            out.extend_from_slice(prompt.as_bytes());
            if !secret {
                out.extend_from_slice(self.line.as_bytes());
            }
        } else {
            out.extend_from_slice(prompt.as_bytes());
            if !secret {
                out.extend_from_slice(self.line.as_bytes());
            }
            out.extend_from_slice(b"\x1b[J");
        }
        let (target_row, target_col, _, target_pending_wrap) =
            line_geometry(width, total_chars, cursor_chars);
        if cursor_chars < total_chars {
            if width == 0 || (end_row == target_row && !end_pending_wrap) {
                let after_cursor = total_chars - cursor_chars;
                if after_cursor > 0 {
                    out.extend_from_slice(format!("\x1b[{after_cursor}D").as_bytes());
                }
            } else {
                out.push(b'\r');
                if end_row > target_row {
                    let up = end_row - target_row;
                    out.extend_from_slice(format!("\x1b[{up}A").as_bytes());
                }
                if target_col > 0 {
                    out.extend_from_slice(format!("\x1b[{target_col}C").as_bytes());
                }
            }
        }
        self.rendered_cursor_row = target_row;
        self.rendered_cursor_col = target_col;
        self.rendered_end_row = end_row;
        self.rendered_pending_wrap = target_pending_wrap;
        self.rendered_active = true;
    }

    fn next_character(&self, pos: usize) -> usize {
        self.line[pos..]
            .char_indices()
            .nth(1)
            .map_or(self.line.len(), |(i, _)| pos + i)
    }
    fn insert(&mut self, text: &str) {
        self.line.insert_str(self.cursor, text);
        self.cursor += text.len();
    }
    fn recall_history(&mut self, previous: bool) -> bool {
        let history_log = if self.context.mode == ModeCli::Operational {
            &self.history_operational
        } else {
            &self.history_configuration
        };
        if history_log.is_empty() {
            return false;
        }
        // A position beyond the current history (mode change) is forgotten, never read.
        let current = self.index_history.filter(|n| *n <= history_log.len());
        let index = match (current, previous) {
            (None, true) => history_log.len() - 1,
            (None, false) => return false,
            (Some(0), true) => return false,
            (Some(n), true) => n - 1,
            (Some(n), false) if n >= history_log.len() - 1 => {
                self.index_history = Some(history_log.len());
                if self.line.is_empty() && self.cursor == 0 {
                    return false;
                }
                self.line.clear();
                self.cursor = 0;
                return true;
            }
            (Some(n), false) => n + 1,
        };
        let Some(line) = history_log.get(index) else {
            self.index_history = None;
            return false;
        };
        self.line = line.clone();
        self.index_history = Some(index);
        self.cursor = self.line.len();
        true
    }

    fn line_contains_secret(&self, line: &str) -> bool {
        line_contains_secret(line)
    }

    async fn close(&self) -> String {
        let core = &self.listeners_context.core;
        match self.config_mode {
            SessionConfigMode::Exclusive => {
                self.waiting().clear();
                let _ = core.cancel_candidate(&self.info.identity).await;
                let _ = core
                    .register_exclusive_cli(&self.info.identity, false)
                    .await;
                let _ = core
                    .release_lock(&self.info.identity, Datastore::Candidate)
                    .await;
                self.candidate_modified
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            SessionConfigMode::Private => {
                self.waiting().clear();
                let _ = core.close_private_candidate(&self.info.identity).await;
                self.candidate_modified
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            SessionConfigMode::Shared => {}
        }
        let changes = self.config_mode == SessionConfigMode::Shared
            && self
                .candidate_modified
                .load(std::sync::atomic::Ordering::Acquire);
        let end = core.session_terminated(self.info.id).await;
        self.listeners_context.sessions.close(self.info.id);
        let mut message = String::new();
        if changes {
            message.push_str("Uncommitted changes remain in candidate.\r\n");
        }
        if !self.waiting().is_empty() {
            message.push_str("Uncommitted inventory changes are lost.\r\n");
        }
        if let Err(e) = end {
            message.push_str(&format!("Error ending the session: {e}\r\n"));
        }
        message
    }

    async fn replacement_edition(
        &self,
        edition: Edition,
        device: Option<nos_store::engine::DeviceId>,
    ) -> Result<Edition, String> {
        let root = match &device {
            Some(id) => crate::tls::NorthboundTarget::Device {
                id: id.clone(),
                path: nos_data::path::DataPath::root(),
            },
            None => crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
        };
        let prior = self
            .listeners_context
            .core
            .read_config_for_write(
                &self.info.identity,
                Datastore::Candidate,
                &root,
                ReadVersion::Current,
            )
            .await
            .map_err(|error| rendered_error(&error))?
            .unwrap_or_else(|| nos_data::tree::DataTree::new(edition.schema.clone()));
        let mut desired = if self.context.position.as_ref().is_some_and(|position| {
            !position.path().is_root() && position.device() == device.as_ref()
        }) {
            let mut tree = prior.clone();
            if let Some(position) = self.context.position.as_ref()
                && let Err(error) = tree.delete(position.path())
            {
                return Err(error.to_string());
            }
            tree
        } else {
            nos_data::tree::DataTree::new(edition.schema.clone())
        };
        nos_data::merge::apply_edition(
            &mut desired,
            &edition,
            nos_data::merge::DefaultOperation::Merge,
        )
        .map_err(|error| error.to_string())?;
        let difference =
            nos_data::diff::diff(&prior, &desired).map_err(|error| error.to_string())?;
        Ok(difference.in_revision(nos_data::merge::Deletion::Delete))
    }

    async fn apply_c_lines(&mut self, text: &str, replace: bool) -> (String, bool) {
        let mut edition: Option<Edition> = None;
        let mut device = None;
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parsed = match self.parse(line).await {
                Ok(command) => command,
                Err(error) => {
                    return (
                        format!("Error: line {}: {}\r\n", index + 1, error.message),
                        false,
                    );
                }
            };
            let (target, value) = match parsed {
                CliCommand::Define { target, value } => (target, value),
                _ => {
                    return (
                        format!(
                            "Error: line {}: expected a configuration assignment\r\n",
                            index + 1
                        ),
                        false,
                    );
                }
            };
            let schema = if let Some(id) = target.device() {
                match self.listeners_context.core.schema_device(id).await {
                    Ok(schema) => schema,
                    Err(error) => {
                        return (
                            format!("Error: line {}: {}\r\n", index + 1, rendered_error(&error)),
                            false,
                        );
                    }
                }
            } else {
                self.listeners_context.core.schema_server()
            };
            let path = nos_data::path::DataPath::from_steps(
                target
                    .path()
                    .steps()
                    .iter()
                    .cloned()
                    .map(|mut step| {
                        step.predicate = nos_data::path::Predicate::NoneValue;
                        step
                    })
                    .collect(),
            );
            let Some(node) = schema.node(&path.to_string()).ok() else {
                return (
                    format!("Error: line {}: unknown configuration node\r\n", index + 1),
                    false,
                );
            };
            let value = match value {
                Some(value) => {
                    let mut tree = nos_data::tree::DataTree::new(schema.clone());
                    if let Err(error) = tree.define_text(target.path(), &value) {
                        return (format!("Error: line {}: {error}\r\n", index + 1), false);
                    }
                    tree.obtain(target.path())
                        .and_then(|view| view.value())
                        .cloned()
                }
                None if node.kind() == NodeKind::LeavesList => {
                    let Some(nos_data::path::Predicate::DataValue(text)) = target
                        .path()
                        .steps()
                        .last()
                        .map(|step| step.predicate.clone())
                    else {
                        return (
                            format!("Error: line {}: leaf-list value is missing\r\n", index + 1),
                            false,
                        );
                    };
                    let mut tree = nos_data::tree::DataTree::new(schema.clone());
                    if let Err(error) = tree.define_text(target.path(), &text) {
                        return (format!("Error: line {}: {error}\r\n", index + 1), false);
                    }
                    tree.obtain(target.path())
                        .and_then(|view| view.value())
                        .cloned()
                }
                None if node.kind() == NodeKind::Leaf
                    && node
                        .leaf_type()
                        .is_some_and(|t| t.kind() == nos_yang::schema::TypeKind::Empty) =>
                {
                    Some(nos_data::value::DataValue::Empty)
                }
                None => None,
            };
            let edit = edition.get_or_insert_with(|| Edition::new_value(schema.clone()));
            if let Err(error) = edit.add(
                target.path(),
                Some(if node.kind() == NodeKind::Leaf {
                    OperationKind::Replacement
                } else {
                    OperationKind::Merge
                }),
                value,
                None,
            ) {
                return (format!("Error: line {}: {error}\r\n", index + 1), false);
            }
            device = target.device().cloned();
        }
        let Some(mut edition) = edition else {
            return (String::new(), false);
        };
        if replace {
            edition = match self.replacement_edition(edition, device.clone()).await {
                Ok(edition) => edition,
                Err(error) => return (format!("Error: {error}\r\n"), false),
            };
        }
        if let Err(error) = self.authorize_cli_edition(&edition, device.as_ref()) {
            return (format!("Error: {}\r\n", rendered_error(&error)), false);
        }
        let modification = NorthboundModification {
            device,
            target: ModificationTarget::Edition(edition),
        };
        match self
            .listeners_context
            .core
            .modify_candidate(&self.info.identity, vec![modification])
            .await
        {
            Ok(()) => {
                self.candidate_modified
                    .store(true, std::sync::atomic::Ordering::Release);
                (String::new(), false)
            }
            Err(error) => (format!("Error: {}\r\n", rendered_error(&error)), false),
        }
    }

    fn known_block_roots(&self, device_schema: Option<&nos_yang::context::YangContext>) -> String {
        let server_schema;
        let schema = if let Some(schema) = device_schema {
            schema
        } else {
            server_schema = self.listeners_context.core.schema_server();
            &server_schema
        };
        let names = schema
            .roots()
            .into_iter()
            .map(|node| node.name().to_owned())
            .collect::<Vec<_>>();
        format_known_names(names)
    }

    fn block_statement_schema_node<'a>(
        schema: &'a nos_yang::context::YangContext,
        path: &[String],
    ) -> (Option<nos_yang::schema::NodeSchema<'a>>, Option<usize>) {
        let Some(mut current) = schema
            .roots()
            .into_iter()
            .find(|node| node.name() == path.first().map(String::as_str).unwrap_or(""))
        else {
            return (None, None);
        };
        let mut index = 1;
        while index < path.len() {
            if current.kind() == NodeKind::List {
                for key in current.keys() {
                    if index >= path.len() {
                        break;
                    }
                    if key.canonize(&path[index]).is_err() {
                        return (Some(key), Some(index));
                    }
                    index += 1;
                    if index == path.len() {
                        return (Some(key), Some(index - 1));
                    }
                }
                if index >= path.len() {
                    break;
                }
            }
            let Some(next) = current
                .children_data()
                .into_iter()
                .find(|node| node.name() == path[index])
            else {
                return (None, None);
            };
            current = next;
            index += 1;
        }
        (Some(current), None)
    }

    async fn apply_block(&mut self, text: &str, replace: bool) -> (String, bool) {
        let indented_style = text
            .lines()
            .any(|line| line.starts_with(' ') || line.starts_with('\t') || line.trim() == "!")
            || text
                .lines()
                .next()
                .is_some_and(|line| line.trim().starts_with("devices device "));
        if !text.contains('{')
            && !text.contains('}')
            && !text.trim_start().starts_with('<')
            && !indented_style
        {
            return self.apply_c_lines(text, replace).await;
        }
        if text.trim_start().starts_with('<') {
            let schema = if let Some(id) = self
                .context
                .position
                .as_ref()
                .and_then(|target| target.device())
            {
                match self.listeners_context.core.schema_device(id).await {
                    Ok(schema) => schema,
                    Err(error) => return (format!("Error: {}\r\n", rendered_error(&error)), false),
                }
            } else {
                self.listeners_context.core.schema_server()
            };
            let mut edition = match nos_data::codec_xml::decoder_edition_xml(
                &schema,
                text.as_bytes(),
                &nos_data::codec_xml::DecodingOptions::default(),
            ) {
                Ok(edition) => edition,
                Err(error) => return (format!("Error: {error}\r\n"), false),
            };
            let device = self
                .context
                .position
                .as_ref()
                .and_then(|target| target.device().cloned());
            if replace {
                edition = match self.replacement_edition(edition, device.clone()).await {
                    Ok(edition) => edition,
                    Err(error) => return (format!("Error: {error}\r\n"), false),
                };
            }
            if let Err(error) = self.authorize_cli_edition(&edition, device.as_ref()) {
                return (format!("Error: {}\r\n", rendered_error(&error)), false);
            }
            let modification = NorthboundModification {
                device,
                target: ModificationTarget::Edition(edition),
            };
            return match self
                .listeners_context
                .core
                .modify_candidate(&self.info.identity, vec![modification])
                .await
            {
                Ok(()) => {
                    self.candidate_modified
                        .store(true, std::sync::atomic::Ordering::Release);
                    (String::new(), false)
                }
                Err(error) => (format!("Error: {}\r\n", rendered_error(&error)), false),
            };
        }
        let statements = match super::config_blocks::parse(text) {
            Ok(statements) => statements,
            Err(error) => return (format!("Error: {error}\r\n"), false),
        };
        let mut schema_device = None;
        if let Some(crate::tls::NorthboundTarget::Device { id, .. }) = &self.context.position {
            match self.listeners_context.core.schema_device(id).await {
                Ok(schema) => schema_device = Some(schema),
                Err(error) => return (format!("Error: {}\r\n", rendered_error(&error)), false),
            }
        }
        let mut edition: Option<Edition> = None;
        let mut target_device = None;
        for statement in statements {
            if statement.value.is_none()
                && (statement.path.as_slice() == ["configure"]
                    || (statement.path.len() == 4
                        && statement.path[0] == "devices"
                        && statement.path[1] == "device"
                        && statement.path[3] == "config"))
            {
                continue;
            }
            let mut path = statement
                .path
                .iter()
                .map(|word| curly_word(word))
                .collect::<Vec<_>>()
                .join(" ");
            if statement
                .path
                .first()
                .is_some_and(|word| word == "configure")
                && let Some(crate::tls::NorthboundTarget::Device { id, .. }) =
                    &self.context.position
            {
                path = format!("devices device {id} config {path}");
            }
            let assignment = statement
                .value
                .as_ref()
                .map_or_else(|| path.clone(), |value| format!("{path} {value}"));
            if let Some(values) = statement.leaf_list_values.as_ref() {
                for item in values {
                    let assignment = format!("{path} {}", curly_word(item));
                    let target = match self.parse(&assignment).await {
                        Ok(CliCommand::Define {
                            target,
                            value: None,
                        }) => target,
                        Ok(_) => {
                            return (
                                format!("Error: line {}: expected a leaf-list\r\n", statement.line),
                                false,
                            );
                        }
                        Err(error) => {
                            return (
                                format!("Error: line {}: {}\r\n", statement.line, error.message),
                                false,
                            );
                        }
                    };
                    let schema = if let Some(id) = target.device() {
                        match schema_device.clone() {
                            Some(schema) => schema,
                            None => match self.listeners_context.core.schema_device(id).await {
                                Ok(schema) => schema,
                                Err(error) => {
                                    return (
                                        format!(
                                            "Error: line {}: {}\r\n",
                                            statement.line,
                                            rendered_error(&error)
                                        ),
                                        false,
                                    );
                                }
                            },
                        }
                    } else {
                        self.listeners_context.core.schema_server()
                    };
                    let mut tree = nos_data::tree::DataTree::new(schema.clone());
                    if let Err(error) = tree.define_text(target.path(), item) {
                        return (
                            format!("Error: line {}: {error}\r\n", statement.line),
                            false,
                        );
                    }
                    let value = tree
                        .obtain(target.path())
                        .and_then(|view| view.value())
                        .cloned();
                    let edit = edition.get_or_insert_with(|| Edition::new_value(schema));
                    if let Err(error) =
                        edit.add(target.path(), Some(OperationKind::Merge), value, None)
                    {
                        return (
                            format!("Error: line {}: {error}\r\n", statement.line),
                            false,
                        );
                    }
                    target_device = target.device().cloned();
                }
                continue;
            }
            let parsed = match self.parse(&assignment).await {
                Ok(command) => command,
                Err(error) => {
                    if matches!(
                        error.message.as_str(),
                        "unknown or unexpected word" | "ambiguous word"
                    ) {
                        let element = statement.path.last().map(String::as_str).unwrap_or("");
                        let parent = statement
                            .path
                            .iter()
                            .take(statement.path.len().saturating_sub(1))
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(" ");
                        if statement.path.len() == 1 {
                            match &self.context.position {
                                Some(crate::tls::NorthboundTarget::Server(pos_path))
                                    if !pos_path.is_root() =>
                                {
                                    let server_schema = self.listeners_context.core.schema_server();
                                    let known = schema_node_at(&server_schema, pos_path)
                                        .map(|node| {
                                            format_known_names(
                                                node.children_data()
                                                    .into_iter()
                                                    .filter(|n| n.is_config())
                                                    .map(|n| n.name().to_owned())
                                                    .collect(),
                                            )
                                        })
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| "none".to_owned());
                                    let is_root_name = element == "devices"
                                        || server_schema
                                            .roots()
                                            .iter()
                                            .any(|r| r.name() == element);
                                    let hint = if is_root_name {
                                        " (use 'top' to return to root)"
                                    } else {
                                        ""
                                    };
                                    let location = format!("under {}", cli_path_display(pos_path));
                                    return (
                                        format!(
                                            "Error: line {}: unknown element '{element}' {location} (known: {known}){hint}\r\n",
                                            statement.line
                                        ),
                                        false,
                                    );
                                }
                                Some(crate::tls::NorthboundTarget::Device {
                                    id,
                                    path: pos_path,
                                }) if !pos_path.is_root() => {
                                    let dev_schema =
                                        schema_device.as_deref().map(Ok).unwrap_or_else(|| Err(()));
                                    let known = dev_schema
                                        .ok()
                                        .and_then(|s| schema_node_at(s, pos_path))
                                        .map(|node| {
                                            format_known_names(
                                                node.children_data()
                                                    .into_iter()
                                                    .filter(|n| n.is_config())
                                                    .map(|n| n.name().to_owned())
                                                    .collect(),
                                            )
                                        })
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| {
                                            self.known_block_roots(schema_device.as_deref())
                                        });
                                    let is_root_name = element == "devices"
                                        || schema_device.as_deref().is_some_and(|s| {
                                            s.roots().iter().any(|r| r.name() == element)
                                        });
                                    let hint = if is_root_name {
                                        " (use 'top' to return to root)"
                                    } else {
                                        ""
                                    };
                                    let location = format!(
                                        "under devices device {id} config {}",
                                        cli_path_display(pos_path)
                                    );
                                    return (
                                        format!(
                                            "Error: line {}: unknown element '{element}' {location} (known: {known}){hint}\r\n",
                                            statement.line
                                        ),
                                        false,
                                    );
                                }
                                _ => {
                                    let known = self.known_block_roots(schema_device.as_deref());
                                    let location = self
                                        .context
                                        .position
                                        .as_ref()
                                        .and_then(|target| target.device())
                                        .map_or_else(
                                            || "at the configuration root".to_owned(),
                                            |id| {
                                                format!("at the root of devices device {id} config")
                                            },
                                        );
                                    return (
                                        format!(
                                            "Error: line {}: unknown element '{element}' {location} (known: {known})\r\n",
                                            statement.line
                                        ),
                                        false,
                                    );
                                }
                            }
                        }
                        return (
                            format!(
                                "Error: line {}: unknown element '{element}' under {parent}\r\n",
                                statement.line
                            ),
                            false,
                        );
                    }
                    if matches!(
                        error.message.as_str(),
                        "invalid value for the YANG type" | "invalid list key"
                    ) {
                        let has_device_prefix = statement.path.len() >= 4
                            && statement.path[0] == "devices"
                            && statement.path[1] == "device"
                            && statement.path[3] == "config";
                        let (schema, lookup_slice, key_offset) = if has_device_prefix {
                            let resolved = match DeviceId::new(&statement.path[2]) {
                                Ok(id) => self.listeners_context.core.schema_device(&id).await.ok(),
                                Err(_) => None,
                            }
                            .or_else(|| schema_device.clone())
                            .unwrap_or_else(|| self.listeners_context.core.schema_server());
                            (resolved, &statement.path[4..], 4usize)
                        } else {
                            let resolved = schema_device
                                .clone()
                                .unwrap_or_else(|| self.listeners_context.core.schema_server());
                            (resolved, statement.path.as_slice(), 0usize)
                        };
                        let (node, key_pos) =
                            Self::block_statement_schema_node(&schema, lookup_slice);
                        let key_pos = key_pos.map(|pos| pos.saturating_add(key_offset));
                        let offending_value = if error.message == "invalid list key" {
                            key_pos
                                .and_then(|pos| statement.path.get(pos).map(String::as_str))
                                .or_else(|| statement.path.last().map(String::as_str))
                                .unwrap_or("")
                        } else {
                            statement
                                .value
                                .as_deref()
                                .or_else(|| statement.path.last().map(String::as_str))
                                .unwrap_or("")
                        };
                        let node_name = node.map_or_else(
                            || statement.path.last().cloned().unwrap_or_default(),
                            |node| node.name().to_owned(),
                        );
                        let type_name = node
                            .and_then(|node| node.leaf_type())
                            .map(|leaf_type| {
                                leaf_type
                                    .typedef_name()
                                    .and_then(|name| name.rsplit(':').next().map(str::to_owned))
                                    .unwrap_or_else(|| {
                                        format!("{:?}", leaf_type.kind()).to_ascii_lowercase()
                                    })
                            })
                            .unwrap_or_else(|| "YANG type".to_owned());
                        let mut source = if error.message == "invalid list key" {
                            let bad_index =
                                key_pos.unwrap_or_else(|| statement.path.len().saturating_sub(1));
                            statement
                                .path
                                .iter()
                                .enumerate()
                                .map(|(idx, word)| {
                                    if idx == bad_index {
                                        format!("\"{word}\"")
                                    } else {
                                        curly_word(word)
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(" ")
                        } else {
                            statement
                                .path
                                .iter()
                                .map(|word| curly_word(word))
                                .collect::<Vec<_>>()
                                .join(" ")
                        };
                        if let Some(value) = statement.value.as_deref() {
                            source.push(' ');
                            source.push_str(&curly_word(value));
                        }
                        if statement.empty_block || error.message == "invalid list key" {
                            source.push_str(" {");
                        }
                        return (
                            format!(
                                "Error: line {}: invalid value '{}' for {} ({}): \"{}\"\r\n",
                                statement.line, offending_value, node_name, type_name, source
                            ),
                            false,
                        );
                    }
                    return (
                        format!("Error: line {}: {}\r\n", statement.line, error.message),
                        false,
                    );
                }
            };
            let (target, value) = match parsed {
                CliCommand::Define { target, value } => (target, value),
                CliCommand::MultipleTargets {
                    targets,
                    value,
                    deletion: false,
                } => {
                    let Some(first) = targets.first().cloned() else {
                        continue;
                    };
                    let schema = schema_device
                        .clone()
                        .unwrap_or_else(|| self.listeners_context.core.schema_server());
                    let edit = edition.get_or_insert_with(|| Edition::new_value(schema.clone()));
                    for target in targets {
                        let mut tree = nos_data::tree::DataTree::new(schema.clone());
                        let Some(value) = value.as_deref() else {
                            continue;
                        };
                        if let Err(error) = tree.define_text(target.path(), value) {
                            return (
                                format!("Error: line {}: {error}\r\n", statement.line),
                                false,
                            );
                        }
                        let value = tree
                            .obtain(target.path())
                            .and_then(|view| view.value())
                            .cloned();
                        if let Err(error) =
                            edit.add(target.path(), Some(OperationKind::Merge), value, None)
                        {
                            return (
                                format!("Error: line {}: {error}\r\n", statement.line),
                                false,
                            );
                        }
                    }
                    target_device = first.device().cloned();
                    continue;
                }
                _ => {
                    return (
                        format!(
                            "Error: line {}: expected a configuration node\r\n",
                            statement.line
                        ),
                        false,
                    );
                }
            };
            let schema = if let Some(id) = target.device() {
                match schema_device.clone() {
                    Some(schema) => schema,
                    None => match self.listeners_context.core.schema_device(id).await {
                        Ok(schema) => schema,
                        Err(error) => {
                            return (
                                format!(
                                    "Error: line {}: {}\r\n",
                                    statement.line,
                                    rendered_error(&error)
                                ),
                                false,
                            );
                        }
                    },
                }
            } else {
                self.listeners_context.core.schema_server()
            };
            let target_schema_path = nos_data::path::DataPath::from_steps(
                target
                    .path()
                    .steps()
                    .iter()
                    .cloned()
                    .map(|mut step| {
                        step.predicate = nos_data::path::Predicate::NoneValue;
                        step
                    })
                    .collect(),
            );
            let Some(node) = schema.node(&target_schema_path.to_string()).ok() else {
                return (
                    format!(
                        "Error: line {}: unknown configuration node '{}'\r\n",
                        statement.line, target_schema_path
                    ),
                    false,
                );
            };
            if statement.empty_block
                && matches!(node.kind(), NodeKind::Container { presence: false })
            {
                continue;
            }
            let edit = edition.get_or_insert_with(|| Edition::new_value(schema.clone()));
            let value = match value {
                Some(value) => {
                    let mut tree = nos_data::tree::DataTree::new(schema.clone());
                    if let Err(error) = tree.define_text(target.path(), &value) {
                        return (
                            format!("Error: line {}: {error}\r\n", statement.line),
                            false,
                        );
                    }
                    tree.obtain(target.path())
                        .and_then(|view| view.value())
                        .cloned()
                }
                None if node.kind() == NodeKind::LeavesList => {
                    let Some(nos_data::path::Predicate::DataValue(text)) = target
                        .path()
                        .steps()
                        .last()
                        .map(|step| step.predicate.clone())
                    else {
                        return (
                            format!(
                                "Error: line {}: leaf-list value is missing\r\n",
                                statement.line
                            ),
                            false,
                        );
                    };
                    let mut tree = nos_data::tree::DataTree::new(schema.clone());
                    if let Err(error) = tree.define_text(target.path(), &text) {
                        return (
                            format!("Error: line {}: {error}\r\n", statement.line),
                            false,
                        );
                    }
                    tree.obtain(target.path())
                        .and_then(|view| view.value())
                        .cloned()
                }
                None if node.kind() == NodeKind::Leaf
                    && node
                        .leaf_type()
                        .is_some_and(|t| t.kind() == nos_yang::schema::TypeKind::Empty) =>
                {
                    Some(nos_data::value::DataValue::Empty)
                }
                None => None,
            };
            let operation = if node.kind() == NodeKind::Leaf {
                OperationKind::Replacement
            } else {
                OperationKind::Merge
            };
            if let Err(error) = edit.add(target.path(), Some(operation), value, None) {
                return (
                    format!("Error: line {}: {error}\r\n", statement.line),
                    false,
                );
            }
            target_device = target.device().cloned();
        }
        let Some(mut edition) = edition else {
            return (String::new(), false);
        };
        if replace {
            edition = match self
                .replacement_edition(edition, target_device.clone())
                .await
            {
                Ok(edition) => edition,
                Err(error) => return (format!("Error: {error}\r\n"), false),
            };
        }
        if let Err(error) = self.authorize_cli_edition(&edition, target_device.as_ref()) {
            return (format!("Error: {}\r\n", rendered_error(&error)), false);
        }
        let modification = NorthboundModification {
            device: target_device,
            target: ModificationTarget::Edition(edition),
        };
        match self
            .listeners_context
            .core
            .modify_candidate(&self.info.identity, vec![modification])
            .await
        {
            Ok(()) => {
                self.candidate_modified
                    .store(true, std::sync::atomic::Ordering::Release);
                (String::new(), false)
            }
            Err(error) => (format!("Error: {}\r\n", rendered_error(&error)), false),
        }
    }

    fn enter_configuration(&mut self) -> (String, bool) {
        let root = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        if self
            .listeners_context
            .core
            .authorize_may_write(&self.info.identity, &root)
            .is_err()
        {
            return ("Error: access denied\r\n".to_owned(), false);
        }
        self.config_mode = SessionConfigMode::Shared;
        self.context.mode = ModeCli::Configuration;
        self.context.position = None;
        self.previous_positions.clear();
        (String::new(), false)
    }

    async fn enter_configuration_exclusive(&mut self) -> (String, bool) {
        let core = &self.listeners_context.core;
        let root = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        if core
            .authorize_may_write(&self.info.identity, &root)
            .is_err()
        {
            return ("Error: access denied\r\n".to_owned(), false);
        }
        if let Err(err) = core
            .set_lock(&self.info.identity, Datastore::Candidate)
            .await
        {
            if let Ok(Some(holder)) = core.holding_lock(Datastore::Candidate).await {
                return (
                    format!(
                        "Error: configuration is locked by {} (session {})\r\n",
                        holder.user, holder.session
                    ),
                    false,
                );
            }
            return (format!("Error: {}\r\n", rendered_error(&err)), false);
        }
        if let Err(err) = core.register_exclusive_cli(&self.info.identity, true).await {
            let _ = core
                .release_lock(&self.info.identity, Datastore::Candidate)
                .await;
            return (format!("Error: {}\r\n", rendered_error(&err)), false);
        }
        self.config_mode = SessionConfigMode::Exclusive;
        self.context.mode = ModeCli::Configuration;
        self.context.position = None;
        self.previous_positions.clear();
        (String::new(), false)
    }

    async fn enter_configuration_private(&mut self) -> (String, bool) {
        let core = &self.listeners_context.core;
        let root = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        if core
            .authorize_may_write(&self.info.identity, &root)
            .is_err()
        {
            return ("Error: access denied\r\n".to_owned(), false);
        }
        if let Err(err) = core.open_private_candidate(&self.info.identity).await {
            return (format!("Error: {}\r\n", rendered_error(&err)), false);
        }
        self.config_mode = SessionConfigMode::Private;
        self.context.mode = ModeCli::Configuration;
        self.context.position = None;
        self.previous_positions.clear();
        (String::new(), false)
    }

    /// Leaves configuration mode across all exit paths (`exit` at root, `end`, `Ctrl-Z`, `abort`),
    /// enforcing mode-specific cleanup (`Shared` preserves candidate unless `discard`; `Exclusive`
    /// discards uncommitted edits and releases the lock; `Private` drops the isolated sandbox).
    async fn leave_configuration(&mut self, discard: bool) -> String {
        let core = &self.listeners_context.core;
        let mut message = String::new();
        match self.config_mode {
            SessionConfigMode::Shared => {
                if discard {
                    self.waiting().clear();
                    match core.cancel_candidate(&self.info.identity).await {
                        Ok(()) => {
                            self.candidate_modified
                                .store(false, std::sync::atomic::Ordering::Release);
                        }
                        Err(e) => message.push_str(&format!("Error: {e}\r\n")),
                    }
                }
            }
            SessionConfigMode::Exclusive => {
                self.waiting().clear();
                match core.cancel_candidate(&self.info.identity).await {
                    Ok(()) => {
                        self.candidate_modified
                            .store(false, std::sync::atomic::Ordering::Release);
                    }
                    Err(e) => message.push_str(&format!("Error: {e}\r\n")),
                }
                let _ = core
                    .register_exclusive_cli(&self.info.identity, false)
                    .await;
                if let Err(e) = core
                    .release_lock(&self.info.identity, Datastore::Candidate)
                    .await
                {
                    message.push_str(&format!("Error: {}\r\n", rendered_error(&e)));
                }
            }
            SessionConfigMode::Private => {
                self.waiting().clear();
                self.candidate_modified
                    .store(false, std::sync::atomic::Ordering::Release);
                if let Err(e) = core.close_private_candidate(&self.info.identity).await {
                    message.push_str(&format!("Error: {}\r\n", rendered_error(&e)));
                }
            }
        }
        self.config_mode = SessionConfigMode::Shared;
        self.context.mode = ModeCli::Operational;
        self.context.position = None;
        self.previous_positions.clear();
        self.index_history = None;
        message
    }

    /// Leaves configuration mode right after a successful `commit and-quit`.
    async fn leave_configuration_after_commit(&mut self) -> String {
        let core = &self.listeners_context.core;
        let mut message = String::new();
        match self.config_mode {
            SessionConfigMode::Shared => {}
            SessionConfigMode::Exclusive => {
                let _ = core
                    .register_exclusive_cli(&self.info.identity, false)
                    .await;
                if let Err(e) = core
                    .release_lock(&self.info.identity, Datastore::Candidate)
                    .await
                {
                    message.push_str(&format!("Error: {}\r\n", rendered_error(&e)));
                }
            }
            SessionConfigMode::Private => {
                if let Err(e) = core.close_private_candidate(&self.info.identity).await {
                    message.push_str(&format!("Error: {}\r\n", rendered_error(&e)));
                }
            }
        }
        self.config_mode = SessionConfigMode::Shared;
        self.context.mode = ModeCli::Operational;
        self.context.position = None;
        self.previous_positions.clear();
        self.index_history = None;
        message
    }

    async fn rebase_private(&self) -> (String, bool) {
        if self.config_mode != SessionConfigMode::Private {
            return (
                "Error: rebase is only available in configure private mode\r\n".to_owned(),
                false,
            );
        }
        match self
            .listeners_context
            .core
            .rebase_private_candidate(&self.info.identity)
            .await
        {
            Ok(report) if report.conflicts.is_empty() => {
                if report.rebased_targets == 0 {
                    (
                        "Private candidate is already up to date with running.\r\n".to_owned(),
                        false,
                    )
                } else {
                    let suffix = report
                        .new_base
                        .map_or_else(String::new, |c| format!(" (commit {c})"));
                    (
                        format!(
                            "Rebased {} target(s) onto running{suffix}.\r\n",
                            report.rebased_targets
                        ),
                        false,
                    )
                }
            }
            Ok(report) => {
                let mut lines = Vec::with_capacity(report.conflicts.len().saturating_add(2));
                lines.push("Error: rebase conflict with newer running configuration:".to_owned());
                fn fmt_opt(v: &Option<String>) -> &str {
                    v.as_deref().unwrap_or("<absent>")
                }
                for c in &report.conflicts {
                    lines.push(format!(
                        "  [{}] {} (base: {}, running: {}, private: {})",
                        c.scope,
                        c.path,
                        fmt_opt(&c.base_value),
                        fmt_opt(&c.running_value),
                        fmt_opt(&c.candidate_value),
                    ));
                }
                lines.push(
                    "hint: inspect with 'show configuration | compare running', discard conflicting paths with 'revert <path>', then run 'rebase'".to_owned(),
                );
                (format!("{}\r\n", lines.join("\r\n")), false)
            }
            Err(e) => (format!("Error: {}\r\n", rendered_error(&e)), false),
        }
    }

    async fn execute(&mut self, raw: &str) -> (String, bool) {
        let line = raw.trim();
        if line.is_empty() {
            return (String::new(), false);
        }
        let lower = line.to_ascii_lowercase();
        let had_do = self.context.mode == ModeCli::Configuration
            && (lower == "do" || lower.starts_with("do ") || lower.starts_with("do\t"));
        let effective_lower = if had_do {
            lower.get(2..).map(str::trim_start).unwrap_or("")
        } else {
            lower.as_str()
        };
        let effective_line = if had_do {
            line.get(2..).map(str::trim_start).unwrap_or("")
        } else {
            line
        };
        if let Some(operation) = parse_commit_queue_command(effective_line) {
            return (
                self.run_commit_queue_command(operation, had_do).await,
                false,
            );
        }
        if let Some(package) = package_show_command(line, self.context.mode) {
            return (self.show_packages(package).await, false);
        }
        let has_rm_module = self
            .listeners_context
            .core
            .schema_server()
            .module_ref("nos-resource-manager")
            .is_some();
        if let Some(query) =
            parse_resource_pools_show_command(line, self.context.mode, has_rm_module)
        {
            return (self.show_resource_pools(query).await, false);
        }
        if self
            .listeners_context
            .core
            .schema_server()
            .module_ref("nos-cluster")
            .is_some()
            && (self.context.mode == ModeCli::Operational
                || had_do
                || effective_lower.starts_with("show cluster"))
            && let Some(cluster_cmd) = parse_cluster_cli_command(effective_line)
        {
            return (
                self.run_cluster_cli_command(cluster_cmd, had_do).await,
                false,
            );
        }
        if let Some(service_req) = parse_service_command(line, self.context.mode) {
            return (self.run_service_command(service_req).await, false);
        }
        if self.context.mode == ModeCli::Configuration
            && matches!(
                lower.as_str(),
                "load merge terminal" | "load replace terminal"
            )
        {
            self.terminal_load = Some((lower == "load replace terminal", String::new()));
            return (
                "Paste configuration; finish with Ctrl-D, cancel with Ctrl-C.\r\n".to_owned(),
                false,
            );
        }
        if self.context.mode == ModeCli::Configuration && !had_do {
            let words = line.split_whitespace().collect::<Vec<_>>();
            if words.len() == 4
                && words[0].eq_ignore_ascii_case("devices")
                && words[1].eq_ignore_ascii_case("device")
                && words[3].eq_ignore_ascii_case("config")
            {
                let id = match nos_store::engine::DeviceId::new(words[2]) {
                    Ok(id) => id,
                    Err(_) => return ("Error: invalid device identifier\r\n".to_owned(), false),
                };
                if let Err(error) = self.listeners_context.core.schema_device(&id).await {
                    return (format!("Error: {}\r\n", rendered_error(&error)), false);
                }
                self.previous_positions.push(self.context.position.clone());
                self.context.position = Some(crate::tls::NorthboundTarget::Device {
                    id,
                    path: nos_data::path::DataPath::root(),
                });
                return (String::new(), false);
            }
        }
        if devices::is_list_line(line) {
            return (self.show_devices_list().await, false);
        }
        if let Some(filter) = devices::parse_show_authgroups(line) {
            return (self.show_authgroups(filter).await, false);
        }
        if let Some(id) = devices::parse_show_device(line) {
            let id = match nos_store::engine::DeviceId::new(id) {
                Ok(id) => id,
                Err(_) => return ("Error: invalid device identifier\r\n".to_owned(), false),
            };
            let target = crate::tls::NorthboundTarget::Device {
                id: id.clone(),
                path: nos_data::path::DataPath::root(),
            };
            let core = &self.listeners_context.core;
            if core
                .authorize(&self.info.identity, crate::tls::AccessAction::Read, &target)
                .is_err()
            {
                return ("Error: access denied\r\n".to_owned(), false);
            }
            return match core.device_details(&self.info.identity, &id).await {
                Ok(text) => (text.replace("\r\n", "\n").replace('\n', "\r\n"), false),
                Err(error) => (format!("Error: {}\r\n", rendered_error(&error)), false),
            };
        }
        if let Some(analysis) = devices::parse(line) {
            return (self.line_device(analysis).await, false);
        }
        if had_do
            && let Some(analysis) = devices::parse(effective_line)
            && !matches!(
                analysis,
                Ok(DeviceLine::Field { .. }
                    | DeviceLine::Removal(_)
                    | DeviceLine::AuthgroupRemoteName { .. }
                    | DeviceLine::AuthgroupSecretPrompt { .. }
                    | DeviceLine::AuthgroupDelete { .. })
            )
        {
            return (self.line_device(analysis).await, false);
        }
        if lower == "logout"
            || ((lower == "exit" || lower == "quit") && self.context.mode == ModeCli::Operational)
        {
            let message = self.close().await;
            return (format!("{message}Session closed.\r\n"), true);
        }
        if lower == "configure" && self.context.mode == ModeCli::Operational {
            return self.enter_configuration();
        }
        if effective_lower == "show cli" {
            let effective_len = self
                .configured_terminal_length
                .unwrap_or(self.terminal.lines);
            let pagination_state = if effective_len == 0 {
                "disabled (terminal length 0)"
            } else {
                "more"
            };
            let mode_label = match self.config_mode {
                SessionConfigMode::Shared => "shared",
                SessionConfigMode::Exclusive => "exclusive",
                SessionConfigMode::Private => "private",
            };
            return (
                format!(
                    "Screen width: {}\r\nScreen length: {}\r\nHistory: {}\r\nIdle timeout: {:?}\r\nPagination: {}\r\nConfiguration mode: {}\r\nCompletion: space\r\n",
                    self.terminal.columns,
                    effective_len,
                    HISTORY_MAX,
                    self.listeners_context.limits.inactivity_cli,
                    pagination_state,
                    mode_label,
                ),
                false,
            );
        }
        if effective_lower == "who" {
            let s = self
                .listeners_context
                .sessions
                .list_entries()
                .into_iter()
                .map(|s| {
                    let current = if s.id == self.info.id { "* " } else { "  " };
                    format!("{current}{} {}\r\n", s.id, s.identity.name)
                })
                .collect::<String>();
            return (s, false);
        }
        if lower.starts_with("logout session ") {
            let parsed = lower
                .split_whitespace()
                .nth(2)
                .and_then(|x| x.parse::<u32>().ok());
            if let Some(id) = parsed {
                if id == self.info.id {
                    return ("Error: cannot close your own session\r\n".to_owned(), false);
                }
                let owner = self
                    .listeners_context
                    .sessions
                    .list_entries()
                    .into_iter()
                    .find(|entry| entry.id == id)
                    .map(|entry| entry.identity.name);
                if let Some(owner) = owner
                    && self
                        .listeners_context
                        .core
                        .authorize_session_close(&self.info.identity, &owner)
                        .is_err()
                {
                    return ("Error: access denied\r\n".to_owned(), false);
                }
                return (
                    match self
                        .listeners_context
                        .sessions
                        .request_close(id, &self.info.identity)
                    {
                        Ok(()) => match self.listeners_context.core.session_terminated(id).await {
                            Ok(()) => "Close requested.\r\n".to_owned(),
                            Err(error) => format!("Error: {error}\r\n"),
                        },
                        Err(e) => format!("Error: {e}\r\n"),
                    },
                    false,
                );
            }
        }
        if command_reserved_configuration(&lower) && self.context.mode != ModeCli::Configuration {
            return (
                "Error: command reserved for configuration mode\r\n".to_owned(),
                false,
            );
        }
        if self.context.mode == ModeCli::Operational
            && (lower == "commit" || lower.starts_with("commit "))
            && self
                .listeners_context
                .core
                .authorize_may_write(
                    &self.info.identity,
                    &crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
                )
                .is_err()
        {
            return ("Error: access denied\r\n".to_owned(), false);
        }
        if lower == "commit and-quit" {
            let (mut s, _) = self.commit(None, None, None, false, None).await;
            if !s.starts_with("Error:") {
                let leave_msg = self.leave_configuration_after_commit().await;
                s.push_str(&leave_msg);
            }
            return (s, false);
        }
        if lower == "commit check" {
            let r = self
                .listeners_context
                .core
                .validate(&self.info.identity, Datastore::Candidate)
                .await;
            return (
                r.map_or_else(
                    |e| format!("Error: {}\r\n", rendered_error(&e)),
                    |_| "Configuration validated.\r\n".to_owned(),
                ),
                false,
            );
        }
        if lower == "abort" {
            let msg = self.leave_configuration(true).await;
            return (msg, false);
        }
        if lower == "revert" {
            self.waiting().clear();
            let r = self
                .listeners_context
                .core
                .cancel_candidate(&self.info.identity)
                .await;
            if r.is_ok() {
                self.candidate_modified
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            return (
                r.map_or_else(|e| format!("Error: {e}\r\n"), |_| String::new()),
                false,
            );
        }
        if lower.starts_with("revert ") {
            return self.revert_path(line["revert ".len()..].trim()).await;
        }
        if lower.starts_with("delete ") {
            return self
                .edit_candidate(line["delete ".len()..].trim(), "delete")
                .await;
        }
        if lower.starts_with("copy ")
            || lower.starts_with("rename ")
            || lower.starts_with("insert ")
            || lower.starts_with("move ")
        {
            let (action, remains) = line.split_once(' ').unwrap_or((line, ""));
            return self
                .edit_candidate(remains.trim(), &action.to_ascii_lowercase())
                .await;
        }
        if lower == "top" {
            self.context.position = None;
            self.previous_positions.clear();
            return (String::new(), false);
        }
        if lower == "end"
            || lower == "ex"
                && !self
                    .listeners_context
                    .core
                    .schema_server()
                    .roots()
                    .iter()
                    .any(|root| root.name() == "ex")
        {
            let msg = self.leave_configuration(false).await;
            return (msg, false);
        }
        if let Some(count) = commit_list::parse(effective_lower) {
            return (self.commit_list(count).await, false);
        }
        if effective_lower == "show history" || effective_lower.starts_with("show history ") {
            let limit = effective_lower
                .split_whitespace()
                .nth(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(20)
                .min(1000);
            let history_log = if self.context.mode == ModeCli::Operational || had_do {
                &self.history_operational
            } else {
                &self.history_configuration
            };
            let start = history_log.len().saturating_sub(limit);
            return (
                history_log[start..]
                    .iter()
                    .enumerate()
                    .map(|(i, line)| format!("{}  {}\r\n", start + i + 1, line))
                    .collect(),
                false,
            );
        }
        if lower == "show"
            || lower == "show configuration"
            || lower == "show configure"
            || lower.starts_with("show configure ")
            || lower.starts_with("show running-config")
            || lower.starts_with("show full-configuration")
            || lower.starts_with("show configuration running")
            || lower.starts_with("show configuration commit changes")
        {
            return self.display(line).await;
        }
        if lower.starts_with("commit")
            && let Ok(CliCommand::Commit {
                confirmed,
                comment,
                label,
                without_effect,
                commit_queue,
            }) = self.parse(line).await
        {
            return self
                .commit(confirmed, comment, label, without_effect, commit_queue)
                .await;
        }
        if lower == "validate" {
            let r = self
                .listeners_context
                .core
                .validate(&self.info.identity, Datastore::Candidate)
                .await;
            return (
                r.map_or_else(
                    |e| format!("Error: {}\r\n", rendered_error(&e)),
                    |_| "Configuration validated.\r\n".to_owned(),
                ),
                false,
            );
        }
        if lower == "exit" && self.context.mode == ModeCli::Configuration {
            if self.context.position.is_some() {
                self.context.position = self.previous_positions.pop().flatten();
                return (String::new(), false);
            }
            let msg = self.leave_configuration(false).await;
            return (msg, false);
        }
        let parsed = self.parse(line).await;
        match parsed {
            Ok(CliCommand::Configure) => self.enter_configuration(),
            Ok(CliCommand::ConfigureExclusive) => self.enter_configuration_exclusive().await,
            Ok(CliCommand::ConfigurePrivate) => self.enter_configuration_private().await,
            Ok(CliCommand::Rebase) => self.rebase_private().await,
            Ok(CliCommand::TerminalLength(len)) => {
                self.configured_terminal_length = Some(len);
                self.pagination = len > 0;
                (String::new(), false)
            }
            Ok(CliCommand::CommitDryRun {
                outformat,
                confirmed,
                comment,
                label,
                commit_queue,
                filters,
            }) => {
                self.commit_dry_run_formatted(
                    outformat,
                    confirmed,
                    comment,
                    label,
                    commit_queue,
                    filters,
                )
                .await
            }
            Ok(CliCommand::Help) => {
                let mode = if had_do {
                    ModeCli::Operational
                } else {
                    self.context.mode
                };
                (help_text_for_mode(mode), false)
            }
            Ok(CliCommand::Root) => {
                self.context.position = None;
                self.previous_positions.clear();
                (String::new(), false)
            }
            Ok(CliCommand::Mount) => {
                if self.context.position.is_some() {
                    self.context.position = self.previous_positions.pop().flatten();
                }
                (String::new(), false)
            }
            Ok(CliCommand::Exit) => {
                if self.context.mode == ModeCli::Operational {
                    let message = self.close().await;
                    (format!("{message}Session closed.\r\n"), true)
                } else {
                    let msg = self.leave_configuration(false).await;
                    (msg, false)
                }
            }
            Ok(CliCommand::Define { target, value })
                if self.context.mode == ModeCli::Configuration =>
            {
                if value.is_none() && !self.is_leaf_list(&target).await {
                    self.previous_positions.push(self.context.position.clone());
                    self.context.position = Some(target);
                    (String::new(), false)
                } else {
                    self.modify(target, value, false).await
                }
            }
            Ok(CliCommand::Define { target, value }) => self.modify(target, value, false).await,
            Ok(CliCommand::Delete { target }) => self.modify(target, None, true).await,
            Ok(CliCommand::MultipleTargets {
                targets,
                value,
                deletion,
            }) => {
                let mut errors = String::new();
                for target in targets {
                    let (s, _) = self.modify(target, value.clone(), deletion).await;
                    if !s.is_empty() {
                        errors.push_str(&s);
                    }
                }
                (errors, false)
            }
            Ok(CliCommand::Commit {
                confirmed,
                comment,
                label,
                without_effect,
                commit_queue,
            }) => {
                self.commit(confirmed, comment, label, without_effect, commit_queue)
                    .await
            }
            Ok(CliCommand::Validate) => {
                let r = self
                    .listeners_context
                    .core
                    .validate(&self.info.identity, Datastore::Candidate)
                    .await;
                (
                    r.map_or_else(
                        |e| format!("Error: {}\r\n", rendered_error(&e)),
                        |_| "Configuration validated.\r\n".to_owned(),
                    ),
                    false,
                )
            }
            Ok(CliCommand::Abandon) => {
                if effective_lower.starts_with("ab") {
                    let msg = self.leave_configuration(true).await;
                    return (msg, false);
                }
                self.waiting().clear();
                let r = self
                    .listeners_context
                    .core
                    .cancel_candidate(&self.info.identity)
                    .await;
                if r.is_ok() {
                    self.candidate_modified
                        .store(false, std::sync::atomic::Ordering::Release);
                }
                (
                    r.map_or_else(|e| format!("Error: {e}\r\n"), |_| String::new()),
                    false,
                )
            }
            Ok(CliCommand::Back(steps)) => self.rollback_configuration(steps.0).await,
            Ok(CliCommand::BackById(target)) => self.rollback_configuration_by_id(target).await,
            Ok(CliCommand::Action { target, arguments }) => {
                self.execute_cli_action(target, arguments).await
            }
            Ok(CliCommand::Show { .. }) => self.display(line).await,
            Ok(CliCommand::Empty) => (String::new(), false),
            Err(e) => (format!("Error: {}\r\n", e.message), false),
        }
    }

    async fn commit_dry_run_formatted(
        &mut self,
        outformat: DryRunOutformat,
        confirmed: Option<u32>,
        comment: Option<String>,
        label: Option<String>,
        commit_queue: Option<crate::tls::NorthCommitQueueOptions>,
        filters: Vec<OutputFilter>,
    ) -> (String, bool) {
        let core = &self.listeners_context.core;
        let plan = match core.prepare_candidate_plan(&self.info.identity).await {
            Ok(p) => p,
            Err(e) if is_empty_commit_error(&e) => {
                if !self.waiting().is_empty() {
                    let inv_preview = self.waiting().preview();
                    return self
                        .finish_filtered_output(inv_preview.trim_end().to_owned(), &filters);
                }
                return ("% No modifications to commit.\r\n".to_owned(), false);
            }
            Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
        };

        let preview_fmt = match outformat {
            DryRunOutformat::Cli => DryRunPreviewFormat::Cli,
            DryRunOutformat::Native => DryRunPreviewFormat::Native,
            DryRunOutformat::Xml => DryRunPreviewFormat::Xml,
        };

        let preview_items = match core
            .preview_plan(&self.info.identity, &plan, preview_fmt)
            .await
        {
            Ok(opt) => opt,
            Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
        };

        let indent_block = |raw: &str, spaces: usize| -> String {
            let pad = " ".repeat(spaces);
            raw.lines()
                .map(|l| format!("{pad}{}", l.trim_end_matches('\r')))
                .collect::<Vec<_>>()
                .join("\r\n")
        };

        let formatted = if let Some(entries) = preview_items {
            if entries.is_empty() || entries.iter().all(|e| e.data.trim().is_empty()) {
                return ("% No modifications to commit.\r\n".to_owned(), false);
            }
            match outformat {
                DryRunOutformat::Native => {
                    let mut blocks = Vec::with_capacity(entries.len().saturating_add(2));
                    blocks.push("native {".to_owned());
                    for entry in entries.into_iter().filter(|e| !e.data.trim().is_empty()) {
                        blocks.push("    device {".to_owned());
                        blocks.push(format!("        name {}", entry.name));
                        blocks.push("        data".to_owned());
                        blocks.push(indent_block(&entry.data, 12));
                        blocks.push("    }".to_owned());
                    }
                    blocks.push("}".to_owned());
                    blocks.join("\r\n")
                }
                DryRunOutformat::Cli => {
                    let mut blocks = Vec::new();
                    blocks.push("cli {".to_owned());
                    blocks.push("    local-node {".to_owned());
                    blocks.push("        data".to_owned());
                    for entry in entries.into_iter().filter(|e| !e.data.trim().is_empty()) {
                        blocks.push(indent_block(&entry.data, 12));
                    }
                    blocks.push("    }".to_owned());
                    blocks.push("}".to_owned());
                    blocks.join("\r\n")
                }
                DryRunOutformat::Xml => {
                    let mut blocks = Vec::new();
                    blocks.push("result-xml {".to_owned());
                    for entry in entries.into_iter().filter(|e| !e.data.trim().is_empty()) {
                        blocks.push("    device {".to_owned());
                        blocks.push(format!("        name {}", entry.name));
                        blocks.push("        data".to_owned());
                        blocks.push(indent_block(&entry.data, 12));
                        blocks.push("    }".to_owned());
                    }
                    blocks.push("}".to_owned());
                    blocks.join("\r\n")
                }
            }
        } else {
            // Fallback for lightweight `Core` implementations returning `Ok(None)` in unit tests.
            match outformat {
                DryRunOutformat::Native => {
                    let mut options = NorthCommitOptions::new_items("cli commit");
                    options.comment = comment;
                    options.label = label;
                    options.without_effect = true;
                    options.commit_queue = commit_queue;
                    options.confirmed = confirmed.map(|s| crate::tls::ConfirmedNorthbound {
                        timeout: std::time::Duration::from_secs(u64::from(s)),
                        persist: None,
                    });
                    let raw = match core.apply_plan(&self.info.identity, &plan, &options).await {
                        Ok(res) => res.plan_text.unwrap_or_default(),
                        Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
                    };
                    if raw.trim().is_empty() {
                        return ("% No modifications to commit.\r\n".to_owned(), false);
                    }
                    format!(
                        "native {{\r\n    device {{\r\n        name {}\r\n        data\r\n{}\r\n    }}\r\n}}",
                        plan.plan.device,
                        indent_block(raw.trim_end(), 12)
                    )
                }
                DryRunOutformat::Xml => {
                    let inner = match nos_data::codec_xml::encoder_edition_xml(
                        &plan.plan.revision_sent,
                        &EncodingOptions {
                            indentation: Some(2),
                            ..EncodingOptions::default()
                        },
                    ) {
                        Ok(s) => s,
                        Err(e) => return (format!("Error: {e}\r\n"), false),
                    };
                    let mut secrets = std::collections::BTreeSet::new();
                    crate::sensitive::plan_secrets(&plan.plan, &mut secrets);
                    let masked = crate::sensitive::mask_values(inner, secrets);
                    if masked.trim().is_empty() {
                        return ("% No modifications to commit.\r\n".to_owned(), false);
                    }
                    format!(
                        "result-xml {{\r\n    local-node {{\r\n        data\r\n{}\r\n    }}\r\n}}",
                        indent_block(masked.trim_end(), 12)
                    )
                }
                DryRunOutformat::Cli => {
                    let srv_root =
                        crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
                    let run_str = core
                        .read_config(
                            &self.info.identity,
                            Datastore::Running,
                            &srv_root,
                            ReadVersion::Current,
                        )
                        .await
                        .ok()
                        .flatten()
                        .filter(|t| !t.roots().is_empty())
                        .map_or_else(String::new, |t| rendered_cli(&t, None));
                    let cand_str = core
                        .read_config(
                            &self.info.identity,
                            Datastore::Candidate,
                            &srv_root,
                            ReadVersion::Current,
                        )
                        .await
                        .ok()
                        .flatten()
                        .filter(|t| !t.roots().is_empty())
                        .map_or_else(String::new, |t| rendered_cli(&t, None));
                    let diff = pipes::render_compare_diff(&run_str, &cand_str);
                    if diff.trim().is_empty() {
                        return ("% No modifications to commit.\r\n".to_owned(), false);
                    }
                    format!(
                        "cli {{\r\n    local-node {{\r\n        data\r\n{}\r\n    }}\r\n}}",
                        indent_block(&diff, 12)
                    )
                }
            }
        };

        self.finish_filtered_output(formatted, &filters)
    }

    fn finish_filtered_output(&mut self, text: String, filters: &[OutputFilter]) -> (String, bool) {
        let filtered = match pipes::apply_text_filters(text, filters) {
            Ok(t) => t,
            Err(msg) => return (format!("Error: {msg}\r\n"), false),
        };
        let paginated = pipes::paginate_output(
            filtered,
            self.terminal.lines,
            self.configured_terminal_length,
            filters,
        );
        self.pagination = !paginated.remaining_pages.is_empty();
        self.next_pages = paginated.remaining_pages;
        (paginated.first_page, false)
    }

    async fn resolve_compare_version(&self, target: CompareTarget) -> Result<ReadVersion, String> {
        match target {
            CompareTarget::Running => Ok(ReadVersion::Current),
            CompareTarget::Rollback(steps) => {
                let Ok(count) = usize::try_from(steps) else {
                    return Err("invalid commit number".to_owned());
                };
                let fetch_limit = count.saturating_add(1).saturating_mul(8).max(256);
                let log = self
                    .listeners_context
                    .core
                    .history_log(&self.info.identity, fetch_limit)
                    .await
                    .map(commit_list::filter_user_commits)
                    .map_err(|e| rendered_error(&e))?;
                let Some(commit) = log.get(count) else {
                    return Err("not enough commits in the history".to_owned());
                };
                Ok(ReadVersion::Commit(commit.number_value))
            }
        }
    }

    async fn render_version_snapshot(
        &self,
        datastore: Datastore,
        version: ReadVersion,
        read_target: &crate::tls::NorthboundTarget,
        scope: Option<&crate::tls::NorthboundTarget>,
        device: Option<&DeviceId>,
    ) -> Result<String, String> {
        let tree_opt = self
            .listeners_context
            .core
            .read_config(&self.info.identity, datastore, read_target, version)
            .await
            .map_err(|e| rendered_error(&e))?;
        let scoped = tree_opt
            .map(|t| {
                let Some(path) = scope.map(crate::tls::NorthboundTarget::path) else {
                    return t;
                };
                if path.is_root() {
                    t
                } else if t.obtain(path).is_some() {
                    t.extract(std::slice::from_ref(path))
                } else {
                    nos_data::tree::DataTree::new(t.schema().clone())
                }
            })
            .filter(|t| !t.roots().is_empty());

        if scope.is_some() {
            return Ok(scoped.map_or_else(String::new, |t| rendered_cli(&t, device)));
        }

        let mut parts = Vec::new();
        if let Some(server_tree) = &scoped {
            parts.push(rendered_cli(server_tree, None));
        }
        if let Ok(ids) = self.listeners_context.core.list_devices().await {
            for id in ids {
                let dev_root = crate::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path: nos_data::path::DataPath::root(),
                };
                if let Ok(Some(dev_tree)) = self
                    .listeners_context
                    .core
                    .read_config(&self.info.identity, datastore, &dev_root, version)
                    .await
                    && !dev_tree.roots().is_empty()
                {
                    parts.push(rendered_cli(&dev_tree, Some(&id)));
                }
            }
        }
        Ok(parts.join("\r\n!\r\n"))
    }

    async fn show_packages(&self, package: Option<&str>) -> String {
        if let Some(name) = package {
            return match self.listeners_context.core.package_detail(name).await {
                Ok(Some(detail)) => format!(
                    "{}\r\n",
                    sanitize_package_detail(&detail).replace('\n', "\r\n")
                ),
                Ok(None) => format!("% No package named {}.\r\n", sanitize_package_output(name)),
                Err(error) => format!("Error: {}\r\n", rendered_error(&error)),
            };
        }
        let mut packages = match self.listeners_context.core.packages_state().await {
            Ok(packages) => packages,
            Err(error) => return format!("Error: {}\r\n", rendered_error(&error)),
        };
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        if packages.is_empty() {
            return "% No entries found.\r\n".to_owned();
        }
        let mut output = String::from("NAME  VERSION  OPER-STATUS  COMPONENTS\r\n");
        for package in packages {
            let components = package
                .components
                .iter()
                .map(|component| component.name.as_str())
                .collect::<Vec<_>>()
                .join(",");
            output.push_str(&format!(
                "{}  {}  {}  {}\r\n",
                sanitize_package_output(&package.name),
                sanitize_package_output(&package.version),
                if package.active { "up" } else { "error" },
                if components.is_empty() {
                    "-"
                } else {
                    &components
                },
            ));
            if let Some(error) = package.error {
                output.push_str(&format!("  {}\r\n", sanitize_package_output(&error)));
            }
        }
        output
    }

    async fn is_leaf_list(&self, target: &crate::tls::NorthboundTarget) -> bool {
        let schema = if let Some(id) = target.device() {
            match self.listeners_context.core.schema_device(id).await {
                Ok(schema) => schema,
                Err(_) => return false,
            }
        } else {
            self.listeners_context.core.schema_server()
        };
        let mut steps = target.path().steps().to_vec();
        if let Some(last) = steps.last_mut() {
            last.predicate = nos_data::path::Predicate::NoneValue;
        }
        let path = nos_data::path::DataPath::from_steps(steps);
        schema
            .node(&path.to_string())
            .is_ok_and(|node| node.kind() == NodeKind::LeavesList)
    }

    async fn parse(&self, line: &str) -> Result<CliCommand, super::analysis::AnalysisError> {
        let schema = self.listeners_context.core.schema_server();
        let identifier = targeted_device(line, &self.context)?;
        let schema_device = match identifier {
            Some(id) => Some(
                self.listeners_context
                    .core
                    .schema_device(&id)
                    .await
                    .map_err(|e| super::analysis::AnalysisError {
                        position: 0,
                        message: rendered_error(&e),
                        expected_all: Vec::new(),
                    })?,
            ),
            None => None,
        };
        let normalized = if line.eq_ignore_ascii_case("commit confirmed") {
            "commit confirmed 600".to_owned()
        } else {
            line.to_owned()
        };
        let mut context = self.context.clone();
        if line.starts_with("ex ") {
            context.position = None;
        }
        parse_line(&normalized, &context, &schema, schema_device.as_deref())
    }

    async fn modify(
        &self,
        target: crate::tls::NorthboundTarget,
        value: Option<String>,
        deletion: bool,
    ) -> (String, bool) {
        let root = match &target {
            crate::tls::NorthboundTarget::Server(_) => {
                crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root())
            }
            crate::tls::NorthboundTarget::Device { id, .. } => {
                crate::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path: nos_data::path::DataPath::root(),
                }
            }
        };
        let lu = self
            .listeners_context
            .core
            .read_config_for_write(
                &self.info.identity,
                Datastore::Candidate,
                &root,
                ReadVersion::Current,
            )
            .await;
        let mut tree = match lu {
            Ok(Some(a)) => a,
            Ok(None) if target.device().is_some() => {
                if self
                    .listeners_context
                    .core
                    .authorize(
                        &self.info.identity,
                        crate::tls::AccessAction::Write,
                        &target,
                    )
                    .is_err()
                {
                    return ("Error: access denied\r\n".to_owned(), false);
                }
                return ("Error: device configuration missing\r\n".to_owned(), false);
            }
            Ok(None) => nos_data::tree::DataTree::new(self.listeners_context.core.schema_server()),
            Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
        };
        let crud_access = if deletion {
            crate::nacm::AccessType::Delete
        } else if tree.obtain(target.path()).is_some() {
            crate::nacm::AccessType::Update
        } else {
            crate::nacm::AccessType::Create
        };
        if let Err(e) = self.listeners_context.core.authorize_crud(
            &self.info.identity,
            crud_access,
            &target,
            Some(tree.schema()),
        ) {
            return (format!("Error: {}\r\n", rendered_error(&e)), false);
        }
        let before_cli_modify = tree.clone();
        let mut schema_path = target.path().steps().to_vec();
        if let Some(last) = schema_path.last_mut() {
            last.predicate = nos_data::path::Predicate::NoneValue;
        }
        let schema_path = nos_data::path::DataPath::from_steps(schema_path);
        let is_leaf_list = tree
            .schema()
            .node(&schema_path.to_string())
            .is_ok_and(|node| node.kind() == NodeKind::LeavesList);
        let outcome = if deletion {
            match tree.delete(target.path()) {
                Ok(true) => Ok(()),
                Ok(false) => return (String::new(), false),
                Err(e) => Err(e),
            }
        } else if is_leaf_list && value.is_none() {
            match tree.create(target.path()) {
                Ok(true) => Ok(()),
                Ok(false) => return (String::new(), false),
                Err(e) => Err(e),
            }
        } else {
            match value {
                Some(v) => tree.define_text(target.path(), &v),
                None => return ("Error: value required\r\n".to_owned(), false),
            }
        };
        if let Err(e) = outcome {
            return (format!("Error: {e}\r\n"), false);
        }
        if deletion
            && let Err(e) = self.authorize_cli_diff(&before_cli_modify, &tree, target.device())
        {
            return (format!("Error: {}\r\n", rendered_error(&e)), false);
        }
        let operation = if deletion {
            OperationKind::Erasure
        } else if is_leaf_list {
            OperationKind::Creation
        } else {
            OperationKind::Replacement
        };
        let value = if deletion {
            None
        } else {
            tree.obtain(target.path())
                .and_then(|view| view.value())
                .cloned()
        };
        let mut edition = Edition::new_value(tree.schema().clone());
        if let Err(e) = edition.add(target.path(), Some(operation), value, None) {
            return (format!("Error: {e}\r\n"), false);
        }
        let modification = NorthboundModification {
            device: target.device().cloned(),
            target: ModificationTarget::Edition(edition),
        };
        match self
            .listeners_context
            .core
            .modify_candidate(&self.info.identity, vec![modification])
            .await
        {
            Ok(()) => {
                self.candidate_modified
                    .store(true, std::sync::atomic::Ordering::Release);
                (String::new(), false)
            }
            Err(e) => (format!("Error: {}\r\n", rendered_error(&e)), false),
        }
    }

    async fn read_candidate(
        &self,
        target: &crate::tls::NorthboundTarget,
    ) -> Result<nos_data::tree::DataTree, String> {
        let root = match target {
            crate::tls::NorthboundTarget::Server(_) => {
                crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root())
            }
            crate::tls::NorthboundTarget::Device { id, .. } => {
                crate::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path: nos_data::path::DataPath::root(),
                }
            }
        };
        match self
            .listeners_context
            .core
            .read_config_for_write(
                &self.info.identity,
                Datastore::Candidate,
                &root,
                ReadVersion::Current,
            )
            .await
        {
            Ok(Some(tree)) => Ok(tree),
            Ok(None) => Err("candidate configuration missing".to_owned()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn record_candidate(
        &self,
        prior: &nos_data::tree::DataTree,
        tree: nos_data::tree::DataTree,
        target: &crate::tls::NorthboundTarget,
    ) -> (String, bool) {
        let edition = match nos_data::diff::diff(prior, &tree) {
            // Nothing changes (`revert` of a node already equal, `move` without
            // effect): nothing is sent and `candidate` is not marked modified.
            Ok(difference) if difference.is_empty() => {
                if let Err(e) = self.listeners_context.core.authorize(
                    &self.info.identity,
                    crate::tls::AccessAction::Write,
                    target,
                ) {
                    return (format!("Error: {}\r\n", rendered_error(&e)), false);
                }
                return (String::new(), false);
            }
            Ok(difference) => difference.in_revision(nos_data::merge::Deletion::Delete),
            Err(e) => return (format!("Error: {e}\r\n"), false),
        };
        if let Err(e) = self.authorize_cli_diff(prior, &tree, target.device()) {
            return (format!("Error: {}\r\n", rendered_error(&e)), false);
        }
        let modification = NorthboundModification {
            device: target.device().cloned(),
            target: ModificationTarget::Edition(edition),
        };
        match self
            .listeners_context
            .core
            .modify_candidate(&self.info.identity, vec![modification])
            .await
        {
            Ok(()) => {
                self.candidate_modified
                    .store(true, std::sync::atomic::Ordering::Release);
                (String::new(), false)
            }
            Err(e) => (format!("Error: {}\r\n", rendered_error(&e)), false),
        }
    }

    async fn parsed_target(&self, path: &str) -> Result<crate::tls::NorthboundTarget, String> {
        match self.parse(&format!("show {}", path)).await {
            Ok(CliCommand::Show {
                target: Some(target),
                ..
            }) => Ok(target),
            Ok(_) => Err("data target expected".to_owned()),
            Err(e) => Err(e.message),
        }
    }

    async fn revert_path(&self, text: &str) -> (String, bool) {
        let target = match self.parsed_target(text).await {
            Ok(c) => c,
            Err(e) => return (format!("Error: {e}\r\n"), false),
        };
        let root = match &target {
            crate::tls::NorthboundTarget::Server(_) => {
                crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root())
            }
            crate::tls::NorthboundTarget::Device { id, .. } => {
                crate::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path: nos_data::path::DataPath::root(),
                }
            }
        };
        let candidate = self
            .listeners_context
            .core
            .read_config_for_write(
                &self.info.identity,
                Datastore::Candidate,
                &root,
                ReadVersion::Current,
            )
            .await;
        let running = self
            .listeners_context
            .core
            .read_config_for_write(
                &self.info.identity,
                Datastore::Running,
                &root,
                ReadVersion::Current,
            )
            .await;
        let (Ok(Some(mut candidate)), Ok(Some(running))) = (candidate, running) else {
            return ("Error: configuration unavailable\r\n".to_owned(), false);
        };
        let prior = candidate.clone();
        let target_text = target.path().to_string();
        if candidate.delete(target.path()).is_err() {
            return ("Error: invalid target\r\n".to_owned(), false);
        }
        if let Some(view) = running.obtain(target.path()) {
            let list_target = view.schema().kind() == NodeKind::List;
            if list_target {
                let _ = candidate.create(target.path());
            }
            let values = running
                .browse()
                .filter_map(|(path, view)| {
                    let text = path.to_string();
                    (text == target_text
                        || text
                            .strip_prefix(&target_text)
                            .is_some_and(|s| s.starts_with('/')))
                    .then(|| view.value().map(|v| (path, v.canonical_form())))
                    .flatten()
                })
                .collect::<Vec<_>>();
            for (path, value) in values {
                if candidate.define_text(&path, &value).is_err() {
                    return ("Error: cannot restore\r\n".to_owned(), false);
                }
            }
        }
        self.record_candidate(&prior, candidate, &target).await
    }

    async fn edit_candidate(&self, remains: &str, action: &str) -> (String, bool) {
        let words = remains.split_whitespace().collect::<Vec<_>>();
        if words.len() < 2 {
            return ("Error: insufficient arguments\r\n".to_owned(), false);
        }
        let (path_words, arg) = match action {
            "insert" | "move" | "copy" | "rename" => {
                (&words[..words.len() - 1], words[words.len() - 1])
            }
            _ => (&words[..], ""),
        };
        let path = path_words.join(" ");
        let target = match self.parsed_target(&path).await {
            Ok(c) => c,
            Err(e) => return (format!("Error: {e}\r\n"), false),
        };
        let mut tree = match self.read_candidate(&target).await {
            Ok(a) => a,
            Err(e) => return (format!("Error: {e}\r\n"), false),
        };
        let prior = tree.clone();
        match action {
            "delete" => match tree.delete(target.path()) {
                Ok(true) => {}
                Ok(false) => return (String::new(), false),
                Err(e) => return (format!("Error: {e}\r\n"), false),
            },
            "insert" => {
                if let Err(e) = tree.create(target.path()) {
                    return (format!("Error: {e}\r\n"), false);
                }
                let position = if arg == "first" {
                    nos_data::tree::Position::First
                } else {
                    nos_data::tree::Position::Last
                };
                if let Err(e) = tree.place(target.path(), position) {
                    return (format!("Error: {e}\r\n"), false);
                }
            }
            "move" => {
                let position = if arg == "first" {
                    nos_data::tree::Position::First
                } else {
                    nos_data::tree::Position::Last
                };
                if let Err(e) = tree.place(target.path(), position) {
                    return (format!("Error: {e}\r\n"), false);
                }
            }
            "copy" | "rename" => {
                let source = target.path().to_string();
                let Some(start) = source.rfind("='") else {
                    return (
                        "Error: the target must be a list entry\r\n".to_owned(),
                        false,
                    );
                };
                let Some(fin_rel) = source[start + 2..].find('\'') else {
                    return ("Error: invalid list key\r\n".to_owned(), false);
                };
                let end = start + 2 + fin_rel;
                let destination = format!("{}{}{}", &source[..start + 2], arg, &source[end..]);
                let Ok(destination) = nos_data::path::DataPath::parse(&destination) else {
                    return ("Error: invalid key\r\n".to_owned(), false);
                };
                let keys = tree
                    .obtain(target.path())
                    .map(|view| {
                        view.schema()
                            .keys()
                            .iter()
                            .map(|key| key.name().to_owned())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let fields = tree
                    .browse()
                    .filter_map(|(path, view)| {
                        let t = path.to_string();
                        let suffix = t.strip_prefix(&source)?;
                        if !suffix.is_empty() && !suffix.starts_with('/') {
                            return None;
                        }
                        if keys.iter().any(|key| suffix == format!("/{}", key)) {
                            return None;
                        }
                        let target =
                            nos_data::path::DataPath::parse(&format!("{}{}", destination, suffix))
                                .ok()?;
                        view.value().map(|v| (target, v.canonical_form()))
                    })
                    .collect::<Vec<_>>();
                if tree.create(&destination).is_err() {
                    return (
                        "Error: destination invalid or already exists\r\n".to_owned(),
                        false,
                    );
                }
                for (path, value) in fields {
                    if let Err(e) = tree.define_text(&path, &value) {
                        return (format!("Error: {e}\r\n"), false);
                    }
                }
                if action == "rename" && tree.delete(target.path()).is_err() {
                    return ("Error: cannot delete the source\r\n".to_owned(), false);
                }
            }
            _ => return ("Error: unknown command\r\n".to_owned(), false),
        }
        self.record_candidate(&prior, tree, &target).await
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.inventory_pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Device-management line (module `devices`): field or removal pending
    /// until the `commit`, or immediate action addressed to the core.
    async fn line_device(&mut self, analysis: Result<DeviceLine, String>) -> String {
        match analysis {
            Err(message) => format!("Error: {message}\r\n"),
            Ok(DeviceLine::Action(request)) => match self.request_device(request, false).await {
                Ok(text) | Err(text) => text,
            },
            Ok(DeviceLine::BulkMigrate {
                devices,
                new_ned_id,
                dry_run,
                no_networking,
                verbose,
            }) => {
                let device_ids = if devices.is_empty() {
                    match self.listeners_context.core.list_devices().await {
                        Ok(ids) => ids,
                        Err(error) => return format!("Error: {}\r\n", rendered_error(&error)),
                    }
                } else {
                    devices
                };
                let mut output = String::new();
                for device in device_ids {
                    let request = crate::tls::DeviceRequest::Migrate {
                        device,
                        new_ned_id: new_ned_id.clone(),
                        dry_run,
                        no_networking,
                        verbose,
                    };
                    match self.request_device(request, false).await {
                        Ok(text) => output.push_str(&text),
                        Err(text) => {
                            output.push_str(&text);
                            return output;
                        }
                    }
                }
                output
            }
            Ok(DeviceLine::ActionDeep(request)) => match self.request_device(request, true).await {
                Ok(text) | Err(text) => text,
            },
            Ok(DeviceLine::GenerateProfile { id, name }) => self.generate_profile(id, name).await,
            Ok(DeviceLine::FetchHostKeysReplace(id)) => {
                self.fetch_host_keys_action(Some(id), true).await
            }
            Ok(DeviceLine::FetchAllHostKeys { replace }) => {
                self.fetch_host_keys_action(None, replace).await
            }
            Ok(_) if self.context.mode != ModeCli::Configuration => {
                "Error: command reserved for configuration mode\r\n".to_owned()
            }
            Ok(DeviceLine::AuthgroupRemoteName {
                group,
                umap_user,
                remote_name,
            }) => {
                self.stage_authgroup_leaf(&group, umap_user.as_deref(), "remote-name", &remote_name)
                    .await
            }
            Ok(DeviceLine::AuthgroupSecretPrompt {
                group,
                umap_user,
                kind,
            }) => {
                let auth_path = nos_data::path::DataPath::parse("/tailf-ncs:devices/authgroups")
                    .unwrap_or_else(|_| nos_data::path::DataPath::root());
                let target = crate::tls::NorthboundTarget::Server(auth_path);
                if self
                    .listeners_context
                    .core
                    .authorize(
                        &self.info.identity,
                        crate::tls::AccessAction::Write,
                        &target,
                    )
                    .is_err()
                {
                    return "Error: access denied\r\n".to_owned();
                }
                self.secret_prompt = Some(PendingSecretPrompt {
                    group,
                    umap_user,
                    kind,
                    pem_buffer: Vec::new(),
                });
                String::new()
            }
            Ok(DeviceLine::AuthgroupDelete { group }) => self.stage_authgroup_delete(&group).await,
            Ok(DeviceLine::Field { id, field }) => {
                self.waiting().field(id, field);
                String::new()
            }
            Ok(DeviceLine::Removal(id)) => {
                self.waiting().removal(id);
                String::new()
            }
        }
    }

    /// `show devices list`: the inventory as a table. Needs read access to the server tree.
    async fn show_devices_list(&self) -> String {
        let core = &self.listeners_context.core;
        let target = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        if core
            .authorize(&self.info.identity, crate::tls::AccessAction::Read, &target)
            .is_err()
        {
            return "Error: access denied\r\n".to_owned();
        }
        match core.list_inventory(&self.info.identity).await {
            Ok(rows) => devices::render_list(&rows),
            Err(e) => format!("Error: {}\r\n", rendered_error(&e)),
        }
    }

    async fn show_authgroups(&self, filter: Result<Option<String>, String>) -> String {
        let group_filter = match filter {
            Ok(f) => f,
            Err(msg) => return format!("Error: {msg}\r\n"),
        };
        let Ok(devices_path) = nos_data::path::DataPath::parse("/tailf-ncs:devices") else {
            return "No authgroup configured.\r\n".to_owned();
        };
        let target = crate::tls::NorthboundTarget::Server(devices_path);
        let core = &self.listeners_context.core;
        if core
            .authorize(&self.info.identity, crate::tls::AccessAction::Read, &target)
            .is_err()
        {
            return "Error: access denied\r\n".to_owned();
        }
        match core
            .read_config(
                &self.info.identity,
                Datastore::Running,
                &target,
                ReadVersion::Current,
            )
            .await
        {
            Ok(Some(tree)) => devices::render_authgroups_tree(&tree, group_filter.as_deref()),
            Ok(None) => "No authgroup configured.\r\n".to_owned(),
            Err(e) => format!("Error: {}\r\n", rendered_error(&e)),
        }
    }

    async fn consume_secret_prompt_line(&mut self, line: String) -> String {
        let mut raw_bytes = line.into_bytes();
        let Some(mut pending) = self.secret_prompt.take() else {
            raw_bytes.fill(0);
            std::hint::black_box(raw_bytes.as_slice());
            return String::new();
        };
        let result = match pending.kind {
            devices::AuthgroupSecretKind::RemotePassword => {
                let text = std::str::from_utf8(&raw_bytes).unwrap_or("").trim();
                if text.is_empty() {
                    "Error: empty secret ignored\r\n".to_owned()
                } else {
                    self.stage_authgroup_leaf(
                        &pending.group,
                        pending.umap_user.as_deref(),
                        "remote-password",
                        text,
                    )
                    .await
                }
            }
            devices::AuthgroupSecretKind::SshPrivateKey => {
                let text = std::str::from_utf8(&raw_bytes)
                    .unwrap_or("")
                    .trim_end_matches('\r');
                let trimmed = text.trim();
                if trimmed.is_empty() && pending.pem_buffer.is_empty() {
                    "Error: empty SSH key input aborted\r\n".to_owned()
                } else if trimmed.is_empty() {
                    let pem_str = std::str::from_utf8(&pending.pem_buffer).unwrap_or("");
                    self.stage_authgroup_leaf(
                        &pending.group,
                        pending.umap_user.as_deref(),
                        "private-key",
                        pem_str,
                    )
                    .await
                } else {
                    if pending
                        .pem_buffer
                        .len()
                        .saturating_add(text.len())
                        .saturating_add(1)
                        > 65_536
                    {
                        "Error: SSH key input exceeds 64 KiB limit\r\n".to_owned()
                    } else {
                        pending.pem_buffer.extend_from_slice(text.as_bytes());
                        pending.pem_buffer.push(b'\n');
                        if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
                            let pem_str = std::str::from_utf8(&pending.pem_buffer).unwrap_or("");
                            self.stage_authgroup_leaf(
                                &pending.group,
                                pending.umap_user.as_deref(),
                                "private-key",
                                pem_str,
                            )
                            .await
                        } else {
                            self.secret_prompt = Some(pending);
                            String::new()
                        }
                    }
                }
            }
        };
        raw_bytes.fill(0);
        std::hint::black_box(raw_bytes.as_slice());
        result
    }

    async fn stage_authgroup_leaf(
        &self,
        group: &str,
        umap_user: Option<&str>,
        leaf: &str,
        value: &str,
    ) -> String {
        let schema = self.listeners_context.core.schema_server();
        let path_str = match umap_user {
            Some(local_user) => format!(
                "/tailf-ncs:devices/authgroups/group[name='{group}']/user[name='{local_user}']/{leaf}"
            ),
            None => {
                format!("/tailf-ncs:devices/authgroups/group[name='{group}']/default-map/{leaf}")
            }
        };
        let Ok(path) = nos_data::path::DataPath::parse(&path_str) else {
            return "Error: invalid authgroup path\r\n".to_owned();
        };
        let target = crate::tls::NorthboundTarget::Server(path.clone());
        if self
            .listeners_context
            .core
            .authorize(
                &self.info.identity,
                crate::tls::AccessAction::Write,
                &target,
            )
            .is_err()
        {
            return "Error: access denied\r\n".to_owned();
        }
        let mut edition = Edition::new_value(schema);
        if let Err(e) = edition.add(
            &path,
            Some(OperationKind::Replacement),
            Some(nos_data::value::DataValue::Chain(value.to_owned())),
            None,
        ) {
            return format!("Error: {e}\r\n");
        }
        let modification = NorthboundModification {
            device: None,
            target: ModificationTarget::Edition(edition),
        };
        match self
            .listeners_context
            .core
            .modify_candidate(&self.info.identity, vec![modification])
            .await
        {
            Ok(()) => {
                self.candidate_modified
                    .store(true, std::sync::atomic::Ordering::Release);
                String::new()
            }
            Err(e) => format!("Error: {}\r\n", rendered_error(&e)),
        }
    }

    async fn stage_authgroup_delete(&self, group: &str) -> String {
        let schema = self.listeners_context.core.schema_server();
        let path_str = format!("/tailf-ncs:devices/authgroups/group[name='{group}']");
        let Ok(path) = nos_data::path::DataPath::parse(&path_str) else {
            return "Error: invalid authgroup path\r\n".to_owned();
        };
        let target = crate::tls::NorthboundTarget::Server(path.clone());
        if self
            .listeners_context
            .core
            .authorize(
                &self.info.identity,
                crate::tls::AccessAction::Write,
                &target,
            )
            .is_err()
        {
            return "Error: access denied\r\n".to_owned();
        }
        let mut edition = Edition::new_value(schema);
        if let Err(e) = edition.add(&path, Some(OperationKind::Erasure), None, None) {
            return format!("Error: {e}\r\n");
        }
        let modification = NorthboundModification {
            device: None,
            target: ModificationTarget::Edition(edition),
        };
        match self
            .listeners_context
            .core
            .modify_candidate(&self.info.identity, vec![modification])
            .await
        {
            Ok(()) => {
                self.candidate_modified
                    .store(true, std::sync::atomic::Ordering::Release);
                String::new()
            }
            Err(e) => format!("Error: {}\r\n", rendered_error(&e)),
        }
    }

    async fn fetch_host_keys_action(
        &self,
        single_device: Option<DeviceId>,
        replace: bool,
    ) -> String {
        use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
        let core = &self.listeners_context.core;
        let auth_target = match &single_device {
            Some(id) => crate::tls::NorthboundTarget::Device {
                id: id.clone(),
                path: nos_data::path::DataPath::root(),
            },
            None => crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
        };
        if core
            .authorize(
                &self.info.identity,
                crate::tls::AccessAction::Write,
                &auth_target,
            )
            .is_err()
        {
            return "Error: access denied\r\n".to_owned();
        }
        let schema = core.schema_server();
        let Ok(rpc_node) = schema.node("/nos-onboarding:fetch-host-keys") else {
            return "Error: nos-onboarding schema is not loaded on this server\r\n".to_owned();
        };
        let Some(input_node) = rpc_node
            .children()
            .into_iter()
            .find(|c| c.kind() == NodeKind::Entry)
        else {
            return "Error: malformed fetch-host-keys schema\r\n".to_owned();
        };
        let mut nodes = Vec::new();
        if let Some(id) = &single_device
            && let Some(dev_leaf) = input_node
                .children()
                .into_iter()
                .find(|c| c.name() == "device")
        {
            nodes.push(NodeOperation::ListLeaf {
                node: dev_leaf.id(),
                value: nos_data::value::DataValue::Chain(id.as_str().to_owned()),
            });
        }
        if let Some(rep_leaf) = input_node
            .children()
            .into_iter()
            .find(|c| c.name() == "replace")
        {
            nodes.push(NodeOperation::Leaf {
                node: rep_leaf.id(),
                value: nos_data::value::DataValue::Boolean(replace),
            });
        }
        let Ok(op_path) = nos_data::path::DataPath::parse("/nos-onboarding:fetch-host-keys") else {
            return "Error: invalid operation path\r\n".to_owned();
        };
        let op = OperationTree {
            schema: Arc::clone(&schema),
            operation: op_path,
            direction: OperationDirection::Entry,
            nodes,
        };
        match core.execute_operation(&self.info.identity, None, op).await {
            Err(e) => format!("Error: {}\r\n", rendered_error(&e)),
            Ok(None) => "Host-key fetch completed.\r\n".to_owned(),
            Ok(Some(out_tree)) => {
                let mut text = String::new();
                for item in &out_tree.nodes {
                    if let NodeOperation::List { keys, children, .. } = item {
                        let dev = keys
                            .first()
                            .map(|(_, v)| v.canonical_form())
                            .unwrap_or_default();
                        let find_leaf = |wanted: &str| -> Option<String> {
                            children.iter().find_map(|c| {
                                if let NodeOperation::Leaf { node, value } = c
                                    && out_tree
                                        .schema
                                        .node_by_id(*node)
                                        .is_some_and(|ns| ns.name() == wanted)
                                {
                                    Some(value.canonical_form())
                                } else {
                                    None
                                }
                            })
                        };
                        let res = find_leaf("result").unwrap_or_else(|| "unknown".to_owned());
                        let fp = find_leaf("fingerprint").unwrap_or_else(|| "-".to_owned());
                        let info = find_leaf("info").unwrap_or_default();
                        if info.is_empty() {
                            text.push_str(&format!("{dev} : {res} ({fp})\r\n"));
                        } else {
                            text.push_str(&format!("{dev} : {res} ({fp}) ; {info}\r\n"));
                        }
                    }
                }
                if text.is_empty() {
                    "No SSH device to probe.\r\n".to_owned()
                } else {
                    text
                }
            }
        }
    }

    /// `show resource-pools [id <pool> | ip <pool>] [allocations]`: operational resource pool
    /// telemetry read from `/nos-resource-manager:resource-pools-state`.
    async fn show_resource_pools(&self, parsed: Result<ResourcePoolShowQuery, String>) -> String {
        use std::fmt::Write as _;

        let query = match parsed {
            Ok(q) => q,
            Err(msg) => return format!("Error: {msg}\r\n"),
        };
        let core = &self.listeners_context.core;
        let state_path =
            nos_data::path::DataPath::parse("/nos-resource-manager:resource-pools-state")
                .unwrap_or_else(|_| nos_data::path::DataPath::root());
        let auth_target = crate::tls::NorthboundTarget::Server(state_path.clone());
        if core
            .authorize(
                &self.info.identity,
                crate::tls::AccessAction::Read,
                &auth_target,
            )
            .is_err()
        {
            return "Error: access denied\r\n".to_owned();
        }
        let root_target = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        let tree = match core.read_state(&self.info.identity, &root_target).await {
            Ok(Some(tree)) => tree,
            Ok(None) => return "No resource pools configured.\r\n".to_owned(),
            Err(err) => return format!("Error: {}\r\n", rendered_error(&err)),
        };

        struct PoolRow {
            kind: &'static str,
            name: String,
            mode: String,
            shrink: String,
            capacity: String,
            allocated: String,
            draining: String,
            available: String,
            util: String,
            free_items: Vec<String>,
            allocations: Vec<(String, String, String, String)>,
        }

        let mut pools: Vec<PoolRow> = Vec::new();
        if let Some(root_view) = tree.obtain(&state_path) {
            for child in root_view.children() {
                let (kind, val_leaf, free_leaf, mode_leaf) = match child.name() {
                    "id-pool" => ("id", "value", "free-range", "strategy"),
                    "ip-pool" => ("ip", "prefix", "free-block", "family"),
                    _ => continue,
                };
                if let Some(filter_kind) = query.kind
                    && filter_kind != kind
                {
                    continue;
                }
                let mut name = String::new();
                let mut mode = String::new();
                let mut shrink = String::new();
                let mut capacity = "0".to_owned();
                let mut allocated = "0".to_owned();
                let mut draining = "0".to_owned();
                let mut available = "0".to_owned();
                let mut util = "0".to_owned();
                let mut free_items = Vec::new();
                let mut allocations = Vec::new();

                for field in child.children() {
                    let fname = field.name();
                    if fname == "name" {
                        if let Some(v) = field.value() {
                            name = v.canonical_form();
                        }
                    } else if fname == mode_leaf {
                        if let Some(v) = field.value() {
                            mode = v.canonical_form();
                        }
                    } else if fname == "shrink-policy" {
                        if let Some(v) = field.value() {
                            shrink = v.canonical_form();
                        }
                    } else if fname == "total-capacity" {
                        if let Some(v) = field.value() {
                            capacity = v.canonical_form();
                        }
                    } else if fname == "allocated-count" {
                        if let Some(v) = field.value() {
                            allocated = v.canonical_form();
                        }
                    } else if fname == "draining-count" {
                        if let Some(v) = field.value() {
                            draining = v.canonical_form();
                        }
                    } else if fname == "available-count" {
                        if let Some(v) = field.value() {
                            available = v.canonical_form();
                        }
                    } else if fname == "utilization-percent" {
                        if let Some(v) = field.value() {
                            util = v.canonical_form();
                        }
                    } else if fname == free_leaf {
                        if let Some(v) = field.value() {
                            free_items.push(v.canonical_form());
                        }
                    } else if fname == "allocation" {
                        let mut alloc_id = String::new();
                        let mut alloc_val = String::new();
                        let mut status = "active".to_owned();
                        let mut owner = "<manual>".to_owned();
                        for af in field.children() {
                            let aname = af.name();
                            if aname == "allocation-id" {
                                if let Some(v) = af.value() {
                                    alloc_id = v.canonical_form();
                                }
                            } else if aname == val_leaf {
                                if let Some(v) = af.value() {
                                    alloc_val = v.canonical_form();
                                }
                            } else if aname == "status" {
                                if let Some(v) = af.value() {
                                    status = v.canonical_form();
                                }
                            } else if aname == "owner-service"
                                && let Some(v) = af.value()
                            {
                                owner = v.canonical_form();
                            }
                        }
                        allocations.push((alloc_id, alloc_val, status, owner));
                    }
                }
                if let Some(wanted_pool) = &query.pool
                    && &name != wanted_pool
                {
                    continue;
                }
                pools.push(PoolRow {
                    kind,
                    name,
                    mode,
                    shrink,
                    capacity,
                    allocated,
                    draining,
                    available,
                    util,
                    free_items,
                    allocations,
                });
            }
        }

        if pools.is_empty() {
            if let (Some(kind), Some(pool_name)) = (query.kind, query.pool.as_deref()) {
                return format!("Error: {kind} pool '{pool_name}' not found\r\n");
            }
            return "No resource pools configured.\r\n".to_owned();
        }

        let mut out = String::new();
        let _ = writeln!(
            out,
            "{:<5} {:<18} {:<12} {:<8} {:<14} {:<10} {:<9} {:<14} UTIL%",
            "TYPE", "POOL", "MODE", "SHRINK", "CAPACITY", "ALLOCATED", "DRAINING", "AVAILABLE"
        );
        for row in &pools {
            let _ = writeln!(
                out,
                "{:<5} {:<18} {:<12} {:<8} {:<14} {:<10} {:<9} {:<14} {}%",
                row.kind,
                row.name,
                row.mode,
                row.shrink,
                row.capacity,
                row.allocated,
                row.draining,
                row.available,
                row.util
            );
        }

        if query.pool.is_some() {
            for row in &pools {
                let free_summary = if row.free_items.is_empty() {
                    "none".to_owned()
                } else {
                    row.free_items.join(", ")
                };
                let _ = writeln!(out, "Free ({}:{}): {free_summary}", row.kind, row.name);
            }
        }

        if query.show_allocations {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{:<18} {:<24} {:<20} {:<10} OWNER",
                "POOL", "ALLOCATION-ID", "VALUE", "STATUS"
            );
            let mut any_alloc = false;
            for row in &pools {
                for (alloc_id, val, status, owner) in &row.allocations {
                    any_alloc = true;
                    let _ = writeln!(
                        out,
                        "{:<18} {:<24} {:<20} {:<10} {}",
                        row.name, alloc_id, val, status, owner
                    );
                }
            }
            if !any_alloc {
                let _ = writeln!(out, "(no allocations)");
            }
        }

        out.replace('\n', "\r\n")
    }

    async fn run_commit_queue_command(
        &self,
        operation: Result<(crate::tls::CommitQueueOperation, crate::tls::AccessAction), String>,
        had_do: bool,
    ) -> String {
        if self.context.mode == ModeCli::Configuration && !had_do {
            return "Error: commit queue commands are available in operational mode\r\n".to_owned();
        }
        let (operation, access) = match operation {
            Ok(operation) => operation,
            Err(message) => return format!("Error: {message}\r\n"),
        };
        let target = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        let core = &self.listeners_context.core;
        if core
            .authorize(&self.info.identity, access, &target)
            .is_err()
        {
            return "Error: access denied\r\n".to_owned();
        }
        match core
            .commit_queue_operation(&self.info.identity, operation)
            .await
        {
            Ok(text) => text.replace("\r\n", "\n").replace('\n', "\r\n"),
            Err(error) => format!("Error: {}\r\n", rendered_error(&error)),
        }
    }

    async fn run_cluster_cli_command(
        &self,
        parsed: Result<ClusterCliCommand, String>,
        had_do: bool,
    ) -> String {
        let cmd = match parsed {
            Ok(c) => c,
            Err(msg) => return format!("Error: {msg}\r\n"),
        };
        let core = &self.listeners_context.core;
        let schema = core.schema_server();
        match cmd {
            ClusterCliCommand::ShowStatus => {
                let Ok(path) = nos_data::path::DataPath::parse("/nos-cluster:cluster-state") else {
                    return "Error: cluster state schema unavailable\r\n".to_owned();
                };
                let target = crate::tls::NorthboundTarget::Server(path.clone());
                if core
                    .authorize(&self.info.identity, crate::tls::AccessAction::Read, &target)
                    .is_err()
                {
                    return "Error: access denied\r\n".to_owned();
                }
                let tree = match core.read_state(&self.info.identity, &target).await {
                    Ok(Some(t)) => t,
                    Ok(None) => return "Cluster: disabled (standalone mode)\r\n".to_owned(),
                    Err(e) => return format!("Error: {}\r\n", rendered_error(&e)),
                };
                if tree.obtain(&path).is_none() {
                    return "Cluster: disabled (standalone mode)\r\n".to_owned();
                }
                let leaf_val = |rel: &str| -> String {
                    nos_data::path::DataPath::parse(&format!("/nos-cluster:cluster-state/{rel}"))
                        .ok()
                        .and_then(|p| tree.obtain(&p))
                        .and_then(|v| v.value().map(nos_data::value::DataValue::canonical_form))
                        .unwrap_or_else(|| "-".to_owned())
                };
                let mut out = format!(
                    "node_id: {}\r\nrole: {}\r\nterm: {}\r\nleader_id: {}\r\nleader_address: {}\r\nquorum: {}\r\nread_only: {}\r\nlast_applied_commit: {}\r\nactive_protocol: {}\r\n",
                    leaf_val("node-id"),
                    leaf_val("role"),
                    leaf_val("term"),
                    leaf_val("leader-id"),
                    leaf_val("leader-address"),
                    leaf_val("quorum"),
                    leaf_val("read-only"),
                    leaf_val("last-applied-commit"),
                    leaf_val("active-protocol"),
                );
                if let Some(root_view) = tree.obtain(&path) {
                    let members: Vec<_> = root_view
                        .children()
                        .into_iter()
                        .filter(|c| c.name() == "member")
                        .collect();
                    if !members.is_empty() {
                        out.push_str("members:\r\n");
                        for m in members {
                            let child_text = |field: &str| -> String {
                                m.children()
                                    .into_iter()
                                    .find(|c| c.name() == field)
                                    .and_then(|c| {
                                        c.value().map(nos_data::value::DataValue::canonical_form)
                                    })
                                    .unwrap_or_else(|| "-".to_owned())
                            };
                            out.push_str(&format!(
                                "  - id={} address={} role={} state={} lag={} reachable={}\r\n",
                                child_text("id"),
                                child_text("address"),
                                child_text("role"),
                                child_text("log-state"),
                                child_text("lag-entries"),
                                child_text("reachable"),
                            ));
                        }
                    }
                }
                out
            }
            other => {
                if self.context.mode == ModeCli::Configuration && !had_do {
                    return "Error: cluster commands are available in operational mode\r\n"
                        .to_owned();
                }
                let (rpc_path_str, input_json) = match other {
                    ClusterCliCommand::ShowStatus => unreachable!(),
                    ClusterCliCommand::TransferLeadership(Some(target_id)) => (
                        "/nos-cluster:cluster-transfer-leadership",
                        serde_json::json!({
                            "nos-cluster:input": { "target-node-id": target_id.to_string() }
                        }),
                    ),
                    ClusterCliCommand::TransferLeadership(None) => (
                        "/nos-cluster:cluster-transfer-leadership",
                        serde_json::json!({ "nos-cluster:input": {} }),
                    ),
                    ClusterCliCommand::SetReadOnly(enabled) => (
                        "/nos-cluster:cluster-set-read-only",
                        serde_json::json!({
                            "nos-cluster:input": { "enabled": enabled }
                        }),
                    ),
                    ClusterCliCommand::AddNode { id, address } => (
                        "/nos-cluster:cluster-add-node",
                        serde_json::json!({
                            "nos-cluster:input": {
                                "node-id": id.to_string(),
                                "address": address,
                            }
                        }),
                    ),
                    ClusterCliCommand::RemoveNode { id } => (
                        "/nos-cluster:cluster-remove-node",
                        serde_json::json!({
                            "nos-cluster:input": { "node-id": id.to_string() }
                        }),
                    ),
                };
                let Ok(op_path) = nos_data::path::DataPath::parse(rpc_path_str) else {
                    return "Error: invalid cluster RPC path\r\n".to_owned();
                };
                let json_bytes = serde_json::to_vec(&input_json).unwrap_or_default();
                let entry = match nos_data::codec_json::decoder_operation_json(
                    &schema,
                    &json_bytes,
                    &nos_data::codec_json::JsonDecodingContext::OperationEntry(op_path),
                    &nos_data::codec_json::JsonDecodingOptions::default(),
                ) {
                    Ok(e) => e,
                    Err(e) => return format!("Error: {e}\r\n"),
                };
                match core
                    .execute_operation(&self.info.identity, None, entry)
                    .await
                {
                    Ok(Some(output)) => {
                        let text = output
                            .nodes
                            .iter()
                            .find_map(|n| match n {
                                nos_data::codec_json::NodeOperation::Leaf { value, .. } => {
                                    Some(value.canonical_form())
                                }
                                _ => None,
                            })
                            .unwrap_or_else(|| "OK".to_owned());
                        format!("{text}\r\n")
                    }
                    Ok(None) => "OK\r\n".to_owned(),
                    Err(e) => format!("Error: {}\r\n", rendered_error(&e)),
                }
            }
        }
    }

    async fn run_service_command(
        &self,
        parsed: Result<crate::tls::ServiceRequest, String>,
    ) -> String {
        let request = match parsed {
            Ok(request) => request,
            Err(message) => return format!("Error: {message}\r\n"),
        };
        let path = nos_data::path::DataPath::parse("/tailf-ncs:services")
            .unwrap_or_else(|_| nos_data::path::DataPath::root());
        let target = crate::tls::NorthboundTarget::Server(path);
        let core = &self.listeners_context.core;
        let authorized = match request.action() {
            crate::tls::AccessAction::Write => {
                core.authorize_may_write(&self.info.identity, &target)
            }
            action => core.authorize(&self.info.identity, action, &target),
        };
        if authorized.is_err() {
            return "Error: access denied\r\n".to_owned();
        }
        match core.manage_service(&self.info.identity, request).await {
            Ok(outcome) => {
                let mut text = outcome.text.replace("\r\n", "\n").replace('\n', "\r\n");
                if !text.is_empty() && !text.ends_with("\r\n") {
                    text.push_str("\r\n");
                }
                text
            }
            Err(error) => format!("Error: {}\r\n", rendered_error(&error)),
        }
    }

    /// `devices device <id> generate-profile <name>`: write-right check, then core call.
    /// Available in operational and configuration modes; no `commit` needed.
    async fn generate_profile(&self, id: nos_store::engine::DeviceId, name: String) -> String {
        let target = crate::tls::NorthboundTarget::Device {
            id: id.clone(),
            path: nos_data::path::DataPath::root(),
        };
        let core = &self.listeners_context.core;
        if core
            .authorize(
                &self.info.identity,
                crate::tls::AccessAction::Write,
                &target,
            )
            .is_err()
        {
            return "Error: access denied\r\n".to_owned();
        }
        let options = crate::tls::OptionsProfilNord {
            name,
            brand: None,
            model: None,
            family: None,
            overwrite: false,
        };
        match core
            .generer_profil(&self.info.identity, &id, &options)
            .await
        {
            Ok(outcome) => outcome.text.replace("\r\n", "\n").replace('\n', "\r\n"),
            Err(e) => format!("Error: {}\r\n", rendered_error(&e)),
        }
    }

    /// Permission check, then core call. `Ok`: text to write; `Err`: already formatted error text.
    async fn request_device(
        &self,
        request: crate::tls::DeviceRequest,
        deep: bool,
    ) -> Result<String, String> {
        let target = crate::tls::NorthboundTarget::Device {
            id: request.device().clone(),
            path: nos_data::path::DataPath::root(),
        };
        let core = &self.listeners_context.core;
        if core
            .authorize(&self.info.identity, request.action(), &target)
            .is_err()
        {
            return Err("Error: access denied\r\n".to_owned());
        }
        let outcome = if deep {
            core.manage_device_deep(&self.info.identity, request).await
        } else {
            core.manage_device(&self.info.identity, request).await
        };
        match outcome {
            Ok(outcome) => {
                let text = outcome.text.replace("\r\n", "\n").replace('\n', "\r\n");
                Ok(text)
            }
            Err(e) => Err(format!("Error: {}\r\n", rendered_error(&e))),
        }
    }

    /// Applies the pending devices, one by one, in input order. On the first
    /// refusal: stop; the remaining ones (and the one that failed) stay pending.
    async fn apply_inventory(&self) -> Result<String, String> {
        let requests = self.waiting().requests();
        let mut output = String::new();
        let mut done = Vec::new();
        for request in requests {
            let id = request.device().clone();
            match self.request_device(request, false).await {
                Ok(text) => {
                    output.push_str(&text);
                    done.push(id);
                }
                Err(error) => {
                    self.waiting().remove_facts(&done);
                    return Err(format!("{output}{error}"));
                }
            }
        }
        self.waiting().remove_facts(&done);
        Ok(output)
    }

    async fn commit(
        &self,
        confirmed: Option<u32>,
        comment: Option<String>,
        label: Option<String>,
        without_effect: bool,
        commit_queue: Option<crate::tls::NorthCommitQueueOptions>,
    ) -> (String, bool) {
        if self.waiting().is_empty() {
            return self
                .commit_candidate(
                    confirmed,
                    comment,
                    label,
                    without_effect,
                    commit_queue,
                    false,
                )
                .await;
        }
        let candidate_modified = self
            .candidate_modified
            .load(std::sync::atomic::Ordering::Acquire);
        let mut output = if without_effect {
            self.waiting().preview()
        } else {
            match self.apply_inventory().await {
                Ok(text) => text,
                Err(error) => return (error, false),
            }
        };
        if !candidate_modified && confirmed.is_none() {
            if !without_effect {
                output.push_str("Commit finished.\r\n");
            }
            return (output, false);
        }
        let (sequence, close) = self
            .commit_candidate(
                confirmed,
                comment,
                label,
                without_effect,
                commit_queue,
                true,
            )
            .await;
        output.push_str(&sequence);
        (output, close)
    }

    /// `show commit list [<n>]`: the latest commits of the store with number, date, author,
    /// label and comment.
    async fn commit_list(&self, count: Result<usize, String>) -> String {
        let count = match count {
            Ok(count) => count,
            Err(usage) => return format!("{usage}\r\n"),
        };
        let fetch_limit = count.saturating_mul(8).max(256);
        match self
            .listeners_context
            .core
            .history_log(&self.info.identity, fetch_limit)
            .await
        {
            Ok(log) => {
                let mut commits = commit_list::filter_user_commits(log);
                commits.truncate(count);
                commit_list::render(&commits)
            }
            Err(e) => format!("Error: {}\r\n", rendered_error(&e)),
        }
    }

    /// `rollback configuration <n>`: `n` counts commits back from the most recent one
    /// (`1` = the commit before the latest state). The configuration of that commit is loaded
    /// into the candidate; `commit` then applies it.
    async fn rollback_configuration(&self, steps: u64) -> (String, bool) {
        let Ok(count) = usize::try_from(steps) else {
            return ("Error: invalid commit number\r\n".to_owned(), false);
        };
        let core = &self.listeners_context.core;
        let root = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        if let Err(e) = core.authorize_may_write(&self.info.identity, &root) {
            return (format!("Error: {}\r\n", rendered_error(&e)), false);
        }
        let fetch_limit = count.saturating_add(1).saturating_mul(8).max(256);
        let log = match core.history_log(&self.info.identity, fetch_limit).await {
            Ok(log) => commit_list::filter_user_commits(log),
            Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
        };
        let Some(commit) = log.get(count) else {
            return (
                "Error: not enough commits in the history\r\n".to_owned(),
                false,
            );
        };
        let target = commit.number_value;
        match core.rollback_candidate(&self.info.identity, target).await {
            Ok(()) => {
                self.candidate_modified
                    .store(true, std::sync::atomic::Ordering::Release);
                (
                    format!(
                        "Rollback to commit {target} prepared (index {count}); commit to apply it.\r\n"
                    ),
                    false,
                )
            }
            Err(e) => (format!("Error: {}\r\n", rendered_error(&e)), false),
        }
    }

    /// `rollback configuration id <commit-id>`: loads the configuration of the explicit commit
    /// number into the candidate; `commit` then applies it.
    async fn rollback_configuration_by_id(
        &self,
        target: nos_store::engine::CommitNumber,
    ) -> (String, bool) {
        let core = &self.listeners_context.core;
        let root = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        if let Err(e) = core.authorize_may_write(&self.info.identity, &root) {
            return (format!("Error: {}\r\n", rendered_error(&e)), false);
        }
        match core.rollback_candidate(&self.info.identity, target).await {
            Ok(()) => {
                self.candidate_modified
                    .store(true, std::sync::atomic::Ordering::Release);
                (
                    format!("Rollback to commit {target} prepared; commit to apply it.\r\n"),
                    false,
                )
            }
            Err(e) => (format!("Error: {}\r\n", rendered_error(&e)), false),
        }
    }

    fn authorize_cli_diff(
        &self,
        before: &nos_data::tree::DataTree,
        after: &nos_data::tree::DataTree,
        device: Option<&nos_store::engine::DeviceId>,
    ) -> Result<(), crate::errors::NorthError> {
        let diff = nos_data::diff::diff(before, after)
            .map_err(|e| crate::errors::NorthError::Data(Box::new(e)))?;
        let mut checks = Vec::new();
        for change in diff.changes() {
            match &change.kind {
                nos_data::diff::ChangeKind::Created { content, .. } => {
                    collect_cli_subtree_checks(
                        content.view(),
                        crate::nacm::AccessType::Create,
                        &mut checks,
                    );
                }
                nos_data::diff::ChangeKind::Deleted { old, .. } => {
                    collect_cli_subtree_checks(
                        old.view(),
                        crate::nacm::AccessType::Delete,
                        &mut checks,
                    );
                }
                nos_data::diff::ChangeKind::ModifiedValue { .. }
                | nos_data::diff::ChangeKind::Moved { .. } => {
                    checks.push((change.path.clone(), crate::nacm::AccessType::Update));
                }
            }
        }
        for (path, access) in checks {
            let target = match device {
                Some(id) => crate::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path,
                },
                None => crate::tls::NorthboundTarget::Server(path),
            };
            self.listeners_context.core.authorize_crud(
                &self.info.identity,
                access,
                &target,
                Some(after.schema()),
            )?;
        }
        Ok(())
    }

    fn authorize_cli_edition(
        &self,
        edition: &Edition,
        device: Option<&nos_store::engine::DeviceId>,
    ) -> Result<(), crate::errors::NorthError> {
        let empty = nos_data::tree::DataTree::new(edition.schema.clone());
        let mut after = empty.clone();
        if nos_data::merge::apply_edition(
            &mut after,
            edition,
            nos_data::merge::DefaultOperation::Merge,
        )
        .is_ok()
        {
            self.authorize_cli_diff(&empty, &after, device)?;
        }
        let mut explicit = Vec::new();
        for root in &edition.roots {
            collect_cli_edition_explicit_paths(
                &edition.schema,
                &nos_data::path::DataPath::root(),
                root,
                &mut explicit,
            );
        }
        for (path, access) in explicit {
            let target = match device {
                Some(id) => crate::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path,
                },
                None => crate::tls::NorthboundTarget::Server(path),
            };
            self.listeners_context.core.authorize_crud(
                &self.info.identity,
                access,
                &target,
                Some(&edition.schema),
            )?;
        }
        Ok(())
    }

    async fn execute_cli_action(
        &self,
        target: crate::tls::NorthboundTarget,
        arguments: Vec<(String, String)>,
    ) -> (String, bool) {
        let core = &self.listeners_context.core;
        if let Err(e) = core.authorize(
            &self.info.identity,
            crate::tls::AccessAction::Execution,
            &target,
        ) {
            return (format!("Error: {}\r\n", rendered_error(&e)), false);
        }
        let schema = match target.device() {
            Some(id) => match core.schema_device(id).await {
                Ok(s) => s,
                Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
            },
            None => core.schema_server(),
        };
        let schema_path =
            target
                .path()
                .steps()
                .iter()
                .enumerate()
                .fold(String::new(), |mut acc, (idx, step)| {
                    acc.push('/');
                    if let Some(m) = step.module.as_deref()
                        && (idx == 0 || target.path().steps()[idx - 1].module.as_deref() != Some(m))
                    {
                        acc.push_str(m);
                        acc.push(':');
                    }
                    acc.push_str(&step.name);
                    acc
                });
        let Ok(node) = schema.node(&schema_path) else {
            return ("Error: unknown action\r\n".to_owned(), false);
        };
        let mut params = serde_json::Map::new();
        for (k, v) in arguments {
            params.insert(k, serde_json::Value::String(v));
        }
        let document = serde_json::to_vec(&serde_json::json!({
            format!("{}:input", node.module()): serde_json::Value::Object(params)
        }))
        .unwrap_or_default();
        let entry = match nos_data::codec_json::decoder_operation_json(
            &schema,
            &document,
            &nos_data::codec_json::JsonDecodingContext::OperationEntry(target.path().clone()),
            &nos_data::codec_json::JsonDecodingOptions::default(),
        ) {
            Ok(input) => input,
            Err(e) => return (format!("Error: {e}\r\n"), false),
        };
        match core
            .execute_operation(&self.info.identity, target.device(), entry)
            .await
        {
            Ok(Some(out)) => match nos_data::codec_json::encoder_operation_json(
                &out,
                &JsonEncodingOptions::default(),
            ) {
                Ok(text) => (format!("{}\r\n", text.replace('\n', "\r\n")), false),
                Err(e) => (format!("Error: {e}\r\n"), false),
            },
            Ok(None) => (String::new(), false),
            Err(e) => (format!("Error: {}\r\n", rendered_error(&e)), false),
        }
    }

    async fn commit_candidate(
        &self,
        confirmed: Option<u32>,
        comment: Option<String>,
        label: Option<String>,
        without_effect: bool,
        commit_queue: Option<crate::tls::NorthCommitQueueOptions>,
        had_inventory: bool,
    ) -> (String, bool) {
        let ongoing_confirmation = matches!(
            self.listeners_context.core.confirmation_state().await,
            Ok(Some(_))
        );
        if confirmed.is_none() && !without_effect && ongoing_confirmation {
            return match self
                .listeners_context
                .core
                .confirm(&self.info.identity, None)
                .await
            {
                Ok(()) => ("Commit confirmed.\r\n".to_owned(), false),
                Err(e) => (format!("Error: {}\r\n", rendered_error(&e)), false),
            };
        }
        let empty_notice = || {
            if !without_effect {
                self.candidate_modified
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            if had_inventory && !without_effect {
                ("Commit finished.\r\n".to_owned(), false)
            } else {
                ("% No modifications to commit.\r\n".to_owned(), false)
            }
        };
        let plan = match self
            .listeners_context
            .core
            .prepare_candidate_plan(&self.info.identity)
            .await
        {
            Ok(p) => p,
            Err(e) if !ongoing_confirmation && is_empty_commit_error(&e) => {
                return empty_notice();
            }
            Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
        };
        if plan.empty && !without_effect && !ongoing_confirmation {
            return empty_notice();
        }
        let mut options = NorthCommitOptions::new_items("cli commit");
        options.comment = comment;
        options.label = label;
        options.without_effect = without_effect;
        options.commit_queue = commit_queue;
        options.confirmed = confirmed.map(|s| crate::tls::ConfirmedNorthbound {
            timeout: std::time::Duration::from_secs(u64::from(s)),
            persist: None,
        });
        let outcome = self
            .listeners_context
            .core
            .apply_plan(&self.info.identity, &plan, &options)
            .await;
        match outcome {
            Ok(r) if without_effect => (format!("{}\r\n", r.plan_text.unwrap_or_default()), false),
            Ok(result) => {
                self.candidate_modified
                    .store(false, std::sync::atomic::Ordering::Release);
                let output = result
                    .queue_id
                    .map(|id| format!("commit-queue-id {id}\r\nCommit complete.\r\n"))
                    .unwrap_or_else(|| "Commit finished.\r\n".to_owned());
                (output, false)
            }
            Err(e) if !ongoing_confirmation && is_empty_commit_error(&e) => empty_notice(),
            Err(e) => (format!("Error: {}\r\n", rendered_error(&e)), false),
        }
    }

    async fn display(&mut self, line: &str) -> (String, bool) {
        fn extract_scope_tree(
            tree: nos_data::tree::DataTree,
            scope: Option<&crate::tls::NorthboundTarget>,
        ) -> nos_data::tree::DataTree {
            let Some(path) = scope.map(crate::tls::NorthboundTarget::path) else {
                return tree;
            };
            if path.is_root() {
                tree
            } else if tree.obtain(path).is_some() {
                tree.extract(std::slice::from_ref(path))
            } else if let Some(nos_data::path::Predicate::Keys(wanted_keys)) =
                path.steps().last().map(|step| &step.predicate)
            {
                let steps = path.steps();
                let entries = steps
                    .last()
                    .map(|wanted| {
                        tree.browse()
                            .filter_map(|(candidate, _)| {
                                let candidate_steps = candidate.steps();
                                (candidate_steps.len() == steps.len()
                                    && candidate_steps[..steps.len() - 1]
                                        == steps[..steps.len() - 1]
                                    && candidate_steps.last().is_some_and(|last| {
                                        last.module == wanted.module
                                            && last.name == wanted.name
                                            && matches!(
                                                &last.predicate,
                                                nos_data::path::Predicate::Keys(actual_keys)
                                                    if actual_keys.starts_with(wanted_keys)
                                            )
                                    }))
                                .then_some(candidate)
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                tree.extract(&entries)
            } else {
                nos_data::tree::DataTree::new(tree.schema().clone())
            }
        }

        let lower = line.to_ascii_lowercase();
        let had_do = self.context.mode == ModeCli::Configuration
            && (lower == "do" || lower.starts_with("do ") || lower.starts_with("do\t"));
        let effective_lower = if had_do {
            lower.get(2..).map(str::trim_start).unwrap_or("")
        } else {
            lower.as_str()
        };
        let command = self.parse(line).await;
        let (source_kind, source, target, filters) = match &command {
            Ok(CliCommand::Show {
                source,
                target,
                filters,
                ..
            }) => (
                *source,
                match source {
                    SourceShow::Candidate | SourceShow::Differences => Datastore::Candidate,
                    SourceShow::Running | SourceShow::History => Datastore::Running,
                },
                target.clone(),
                filters.clone(),
            ),
            Ok(_) => return ("Error: unknown show command\r\n".to_owned(), false),
            Err(err) => return (format!("Error: {}\r\n", err.message), false),
        };
        let source = if effective_lower.starts_with("show running-config")
            || effective_lower.starts_with("show configuration running")
        {
            Datastore::Running
        } else {
            source
        };
        let scope = target.as_ref().or_else(|| {
            (!had_do)
                .then_some(self.context.position.as_ref())
                .flatten()
        });
        let root = match scope {
            Some(crate::tls::NorthboundTarget::Device { id, .. }) => {
                crate::tls::NorthboundTarget::Device {
                    id: id.clone(),
                    path: nos_data::path::DataPath::root(),
                }
            }
            _ => crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root()),
        };
        // Read from the root and select the requested path locally. A show target may end at
        // an unkeyed list, which is a valid query in the CLI but not a concrete datastore path.
        let read_target = &root;
        let schema_server = self.listeners_context.core.schema_server();
        let scope_is_state = scope
            .and_then(|target| match target {
                crate::tls::NorthboundTarget::Server(path) if !path.is_root() => {
                    let schema_path = path.steps().iter().enumerate().fold(
                        String::new(),
                        |mut acc, (idx, step)| {
                            acc.push('/');
                            if let Some(m) = step.module.as_deref()
                                && (idx == 0 || path.steps()[idx - 1].module.as_deref() != Some(m))
                            {
                                acc.push_str(m);
                                acc.push(':');
                            }
                            acc.push_str(&step.name);
                            acc
                        },
                    );
                    schema_server
                        .node(&schema_path)
                        .ok()
                        .map(|n| !n.is_config())
                }
                _ => None,
            })
            .unwrap_or(false);
        let reading_state = scope_is_state
            || lower.contains(" etat")
            || lower.ends_with(" etat")
            || lower.contains(" plan")
            || lower.ends_with(" plan")
            || lower.contains("side-effect-queue")
            || lower.contains("zombies");
        let compare_filter = filters.iter().find_map(|f| match f {
            OutputFilter::Compare(target) => Some(*target),
            _ => None,
        });
        let is_diff = compare_filter.is_none()
            && !reading_state
            && ((!had_do
                && self.context.mode == ModeCli::Configuration
                && target.is_none()
                && (lower == "show configuration" || lower.starts_with("show configuration |")))
                || matches!(source_kind, SourceShow::Differences));
        let device = scope.and_then(crate::tls::NorthboundTarget::device);

        let mut text = if is_diff {
            let cand_tree = match self
                .listeners_context
                .core
                .read_config(
                    &self.info.identity,
                    Datastore::Candidate,
                    read_target,
                    ReadVersion::Current,
                )
                .await
            {
                Ok(Some(t)) => Some(extract_scope_tree(t, scope)),
                Ok(None) => None,
                Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
            };
            let run_tree = match self
                .listeners_context
                .core
                .read_config(
                    &self.info.identity,
                    Datastore::Running,
                    read_target,
                    ReadVersion::Current,
                )
                .await
            {
                Ok(Some(t)) => Some(extract_scope_tree(t, scope)),
                Ok(None) => None,
                Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
            };
            let cand_str = cand_tree
                .as_ref()
                .filter(|t| !t.roots().is_empty())
                .map_or_else(String::new, |t| rendered_cli(t, device));
            let run_str = run_tree
                .as_ref()
                .filter(|t| !t.roots().is_empty())
                .map_or_else(String::new, |t| rendered_cli(t, device));
            let mut blocks = Vec::new();
            let main_diff = rendered_cli_changes(&cand_str, &run_str);
            if !main_diff.is_empty() {
                blocks.push(main_diff);
            }
            if scope.is_none()
                && let Ok(ids) = self.listeners_context.core.list_devices().await
            {
                for id in ids {
                    let dev_root = crate::tls::NorthboundTarget::Device {
                        id: id.clone(),
                        path: nos_data::path::DataPath::root(),
                    };
                    let dev_cand = match self
                        .listeners_context
                        .core
                        .read_config(
                            &self.info.identity,
                            Datastore::Candidate,
                            &dev_root,
                            ReadVersion::Current,
                        )
                        .await
                    {
                        Ok(Some(t)) if !t.roots().is_empty() => rendered_cli(&t, Some(&id)),
                        Ok(_) => String::new(),
                        Err(_) => continue,
                    };
                    let dev_run = match self
                        .listeners_context
                        .core
                        .read_config(
                            &self.info.identity,
                            Datastore::Running,
                            &dev_root,
                            ReadVersion::Current,
                        )
                        .await
                    {
                        Ok(Some(t)) if !t.roots().is_empty() => rendered_cli(&t, Some(&id)),
                        Ok(_) => String::new(),
                        Err(_) => continue,
                    };
                    if dev_cand.is_empty() && dev_run.is_empty() {
                        continue;
                    }
                    let dev_diff = rendered_cli_changes(&dev_cand, &dev_run);
                    if !dev_diff.is_empty() {
                        blocks.push(dev_diff);
                    }
                }
            }
            blocks.join("\r\n")
        } else {
            let tree_opt = match if reading_state {
                self.listeners_context
                    .core
                    .read_state(&self.info.identity, read_target)
                    .await
            } else {
                self.listeners_context
                    .core
                    .read_config(
                        &self.info.identity,
                        source,
                        read_target,
                        ReadVersion::Current,
                    )
                    .await
            } {
                Ok(Some(a)) => Some(extract_scope_tree(a, scope)),
                Ok(None) => None,
                Err(e) => return (format!("Error: {}\r\n", rendered_error(&e)), false),
            };
            let scoped_tree = tree_opt.filter(|t| !t.roots().is_empty());

            if scope.is_some() || reading_state {
                match scoped_tree {
                    None if compare_filter.is_some() => String::new(),
                    None => return ("% No entries found.\r\n".to_owned(), false),
                    Some(scoped_tree) => {
                        if lower.contains("display curly-braces") {
                            rendered_curly(&scoped_tree)
                        } else if lower.contains("display xml") {
                            encoder_xml(
                                &scoped_tree,
                                &EncodingOptions {
                                    indentation: Some(2),
                                    ..EncodingOptions::default()
                                },
                            )
                        } else if lower.contains("display json") {
                            encoder_json(
                                &scoped_tree,
                                &JsonEncodingOptions {
                                    scope: if reading_state {
                                        nos_data::validation::Scope::All
                                    } else {
                                        nos_data::validation::Scope::Config
                                    },
                                    ..JsonEncodingOptions::default()
                                },
                            )
                        } else {
                            rendered_cli(&scoped_tree, device)
                        }
                    }
                }
            } else {
                let mut device_trees = Vec::new();
                if let Ok(ids) = self.listeners_context.core.list_devices().await {
                    for id in ids {
                        let dev_root = crate::tls::NorthboundTarget::Device {
                            id: id.clone(),
                            path: nos_data::path::DataPath::root(),
                        };
                        match self
                            .listeners_context
                            .core
                            .read_config(
                                &self.info.identity,
                                source,
                                &dev_root,
                                ReadVersion::Current,
                            )
                            .await
                        {
                            Ok(Some(dev_tree)) if !dev_tree.roots().is_empty() => {
                                device_trees.push((id, dev_tree));
                            }
                            _ => {}
                        }
                    }
                }
                if scoped_tree.is_none() && device_trees.is_empty() {
                    if compare_filter.is_none() {
                        return ("% No entries found.\r\n".to_owned(), false);
                    }
                    String::new()
                } else if lower.contains("display curly-braces") {
                    let mut parts = Vec::new();
                    if let Some(server_tree) = &scoped_tree {
                        parts.push(rendered_curly(server_tree));
                    }
                    for (id, dev_tree) in &device_trees {
                        let inner = rendered_curly(dev_tree)
                            .lines()
                            .map(|l| format!("    {l}"))
                            .collect::<Vec<_>>()
                            .join("\r\n");
                        parts.push(format!("devices device {id} config {{\r\n{inner}\r\n}}"));
                    }
                    parts.join("\r\n")
                } else if lower.contains("display xml") {
                    let xml_opts = EncodingOptions {
                        indentation: Some(2),
                        ..EncodingOptions::default()
                    };
                    if device_trees.is_empty()
                        && let Some(server_tree) = &scoped_tree
                    {
                        encoder_xml(server_tree, &xml_opts)
                    } else {
                        let mut parts = Vec::new();
                        if let Some(server_tree) = &scoped_tree {
                            parts.push(encoder_xml(server_tree, &xml_opts).trim_end().to_owned());
                        }
                        for (id, dev_tree) in &device_trees {
                            let inner = encoder_xml(dev_tree, &xml_opts)
                                .lines()
                                .map(|l| format!("      {l}"))
                                .collect::<Vec<_>>()
                                .join("\r\n");
                            parts.push(format!(
                                "<devices xmlns=\"http://tail-f.com/ns/ncs\">\r\n  <device>\r\n    <name>{id}</name>\r\n    <config>\r\n{inner}\r\n    </config>\r\n  </device>\r\n</devices>"
                            ));
                        }
                        parts.join("\r\n")
                    }
                } else if lower.contains("display json") {
                    let json_opts = JsonEncodingOptions {
                        scope: nos_data::validation::Scope::Config,
                        ..JsonEncodingOptions::default()
                    };
                    if device_trees.is_empty()
                        && let Some(server_tree) = &scoped_tree
                    {
                        encoder_json(server_tree, &json_opts)
                    } else {
                        let mut root_map = scoped_tree
                            .as_ref()
                            .and_then(|t| {
                                serde_json::from_str::<serde_json::Value>(&encoder_json(
                                    t, &json_opts,
                                ))
                                .ok()
                            })
                            .and_then(|v| match v {
                                serde_json::Value::Object(m) => Some(m),
                                _ => None,
                            })
                            .unwrap_or_default();
                        let dev_items = device_trees
                            .iter()
                            .map(|(id, dev_tree)| {
                                let cfg_val = serde_json::from_str::<serde_json::Value>(
                                    &encoder_json(dev_tree, &JsonEncodingOptions::default()),
                                )
                                .unwrap_or_else(|_| serde_json::json!({}));
                                serde_json::json!({
                                    "name": id.to_string(),
                                    "config": cfg_val,
                                })
                            })
                            .collect::<Vec<_>>();
                        root_map.insert(
                            "tailf-ncs:devices".to_owned(),
                            serde_json::json!({ "device": dev_items }),
                        );
                        serde_json::to_string_pretty(&serde_json::Value::Object(root_map))
                            .unwrap_or_default()
                            .replace('\n', "\r\n")
                    }
                } else {
                    let mut parts = Vec::new();
                    if let Some(server_tree) = &scoped_tree {
                        parts.push(rendered_cli(server_tree, None));
                    }
                    for (id, dev_tree) in &device_trees {
                        parts.push(rendered_cli(dev_tree, Some(id)));
                    }
                    parts.join("\r\n!\r\n")
                }
            }
        };
        let device_entry = target.as_ref().and_then(|target| {
            let crate::tls::NorthboundTarget::Server(path) = target else {
                return None;
            };
            let step = path.steps().last()?;
            if step.name != "device" {
                return None;
            }
            let nos_data::path::Predicate::Keys(keys) = &step.predicate else {
                return None;
            };
            let (_, name) = keys.first()?;
            DeviceId::new(name).ok()
        });
        if let Some(id) = device_entry {
            let device_root = crate::tls::NorthboundTarget::Device {
                id: id.clone(),
                path: nos_data::path::DataPath::root(),
            };
            if let Ok(Some(device_tree)) = self
                .listeners_context
                .core
                .read_config(
                    &self.info.identity,
                    source,
                    &device_root,
                    ReadVersion::Current,
                )
                .await
            {
                let rendered = if lower.contains("display curly-braces") {
                    rendered_curly(&device_tree)
                } else if lower.contains("display xml") {
                    encoder_xml(
                        &device_tree,
                        &EncodingOptions {
                            indentation: Some(2),
                            ..EncodingOptions::default()
                        },
                    )
                } else if lower.contains("display json") {
                    encoder_json(&device_tree, &JsonEncodingOptions::default())
                } else {
                    rendered_cli(&device_tree, Some(&id))
                };
                if !rendered.is_empty() {
                    if !text.is_empty() {
                        text.push_str("\r\n");
                    }
                    text.push_str(&rendered);
                }
            }
        }
        if let Some(cmp_target) = compare_filter {
            if reading_state {
                return (
                    "Error: compare filter applies only to configuration data\r\n".to_owned(),
                    false,
                );
            }
            let cmp_version = match self.resolve_compare_version(cmp_target).await {
                Ok(v) => v,
                Err(msg) => return (format!("Error: {msg}\r\n"), false),
            };
            let reference = match self
                .render_version_snapshot(
                    Datastore::Running,
                    cmp_version,
                    read_target,
                    scope,
                    device,
                )
                .await
            {
                Ok(r) => r,
                Err(msg) => return (format!("Error: {msg}\r\n"), false),
            };
            text = pipes::render_compare_diff(&reference, &text);
        }
        self.finish_filtered_output(text, &filters)
    }
}

fn collect_cli_subtree_checks(
    view: nos_data::tree::NodeView<'_>,
    access: crate::nacm::AccessType,
    out: &mut Vec<(nos_data::path::DataPath, crate::nacm::AccessType)>,
) {
    let children = view.children();
    let is_enclosing_np_container = matches!(
        view.schema().kind(),
        NodeKind::Container { presence: false }
    ) && !children.is_empty();
    if !is_enclosing_np_container && !view.schema().is_key() {
        out.push((view.path().clone(), access));
    }
    for child in children {
        collect_cli_subtree_checks(child, access, out);
    }
}

fn collect_cli_edition_explicit_paths(
    schema: &nos_yang::context::YangContext,
    _parent: &nos_data::path::DataPath,
    node: &nos_data::merge::NodeEdition,
    out: &mut Vec<(nos_data::path::DataPath, crate::nacm::AccessType)>,
) {
    let Ok((_, node_schema)) = node.path.resolve(schema) else {
        return;
    };
    let path = &node.path;
    if !node_schema.is_key()
        && let Some(op) = node.operation
    {
        let access = match op {
            OperationKind::Creation => crate::nacm::AccessType::Create,
            OperationKind::Erasure | OperationKind::Removal => crate::nacm::AccessType::Delete,
            OperationKind::Replacement | OperationKind::Merge => crate::nacm::AccessType::Update,
        };
        out.push((path.clone(), access));
    }
    for child in &node.children {
        collect_cli_edition_explicit_paths(schema, path, child, out);
    }
}

impl std::fmt::Debug for SessionCli {
    /// User and mode only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCli")
            .field("identity", &self.info.identity)
            .field("mode", &self.context.mode)
            .finish_non_exhaustive()
    }
}

impl SessionBytes for SessionCli {
    /// See [`SessionCli::opening_bytes`].
    fn opening(&mut self) -> Vec<u8> {
        self.opening_bytes()
    }

    /// Stores the new terminal size. Function written.
    fn resize(&mut self, terminal: &TerminalParameters) {
        self.terminal = terminal.clone();
        self.recompute_rendered_geometry();
    }

    /// See [`SessionCli::receive_bytes`].
    fn receive<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = SessionOutput> + Send + 'a>> {
        Box::pin(self.receive_bytes(bytes))
    }

    fn receive_incremental<'a>(
        &'a mut self,
        bytes: &'a [u8],
        output: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    ) -> Pin<Box<dyn Future<Output = SessionOutput> + Send + 'a>> {
        Box::pin(async move { self.receive_bytes_inner(bytes, Some(&output)).await })
    }
}

/// Factory of interactive sessions. The closing delegated by the server releases the
/// locks held by the session and cancels a confirmed commit that was not persisted.
pub struct CliFactory {
    listeners_context: Arc<ListenersContext>,
}

impl CliFactory {
    /// Builds a factory bound to the core and the server registry.
    pub fn new_value(listeners_context: Arc<ListenersContext>) -> CliFactory {
        CliFactory { listeners_context }
    }
}

impl CliSessionFactory for CliFactory {
    fn open(&self, info: InfoSession, terminal: TerminalParameters) -> Box<dyn SessionBytes> {
        Box::new(SessionCli::new_value(
            self.listeners_context.clone(),
            info,
            terminal,
        ))
    }

    fn session_closed<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let _ = self
                .listeners_context
                .core
                .session_terminated(session.id)
                .await;
        })
    }
}

impl Drop for SessionCli {
    fn drop(&mut self) {
        // The server calls `session_closed` for clean closings. On an abrupt SSH disconnect,
        // russh may drop the channel without delivering `channel_close` to its handler;
        // destroying the CLI session then ensures cleanup of the core's locks.
        if self.is_closed {
            return;
        }
        let core = self.listeners_context.core.clone();
        let session = self.info.id;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = core.session_terminated(session).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn commit_queue_cli_parses_read_actions_and_bounded_waits() {
        let listed = super::parse_commit_queue_command("show devices commit-queue")
            .expect("queue show recognized")
            .expect("queue show parses");
        assert!(matches!(
            listed,
            (
                crate::tls::CommitQueueOperation::List,
                crate::tls::AccessAction::Read
            )
        ));
        let waited = super::parse_commit_queue_command(
            "devices commit-queue queue-item 7 wait-until-completed 4",
        )
        .expect("wait recognized")
        .expect("wait parses");
        assert!(matches!(
            waited,
            (
                crate::tls::CommitQueueOperation::Wait {
                    id: 7,
                    timeout
                },
                crate::tls::AccessAction::Write
            ) if timeout == std::time::Duration::from_secs(4)
        ));
        assert!(
            super::parse_commit_queue_command(
                "devices commit-queue queue-item 7 wait-until-completed 86401"
            )
            .expect("wait recognized")
            .is_err()
        );
    }

    use super::*;
    use crate::errors::{ErrorLabel, ErrorType};
    #[test]
    fn history_detects_separated_and_compound_secret_words() {
        for line in [
            "set password hunter2",
            "set enable-password hunter2",
            "set secret-key hunter2",
            "set api_key hunter2",
            "set private-key hunter2",
            "set passwd hunter2",
            "set token hunter2",
        ] {
            assert!(line_contains_secret(line), "secret not detected: {line}");
        }
        assert!(!line_contains_secret("show interface key-state"));
        assert!(!line_contains_secret("set description secretariat"));
    }

    #[test]
    fn rendered_protocol_error_displays_path_in_display() {
        let error = crate::errors::NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::InvalidValue,
            path: Some("/ex-cli:ex/top/name".to_owned()),
            message: "invalid value".to_owned(),
            app_tag: None,
            info: Vec::new(),
        };
        let rendered = rendered_error(&error);
        assert!(rendered.starts_with("invalid value"));
        assert!(rendered.contains("/ex-cli:ex/top/name"));
        assert!(!rendered.contains("Protocole"));
    }

    #[test]
    fn command_commit_and_quit_blocked_outside_configuration() {
        assert!(command_reserved_configuration("commit and-quit"));
        assert!(!command_reserved_configuration("commit"));
    }

    mod session_real {
        use super::*;
        use crate::errors::NorthError;
        use crate::tls::{
            AccessAction, Authenticator, Core, FutureCore, Identity, Listener, ListenerLimits,
            Method, NorthConfirmationState, NorthPlan, NorthboundCommitResult, NorthboundTarget,
        };
        use nos_data::codec_json::OperationTree;
        use nos_data::merge::{DefaultOperation, apply_edition};
        use nos_data::tree::DataTree;
        use nos_store::engine::{DeviceId, Timestamp};
        use nos_store::history_log::CommitSummary;
        use nos_txn::plan::ModificationTarget;
        use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
        use std::net::IpAddr;
        use std::sync::{Mutex, OnceLock};

        const YANG: &str = r#"
module ex-cli {
  yang-version 1.1;
  namespace "urn:nos:test:ex-cli";
  prefix exc;
  container ex { container top {
    leaf name { type string; }
    leaf description { type string; }
    leaf mtu { type uint16; }
    leaf-list tags { type string; }
    list item { key "id"; ordered-by user; leaf id { type string; } leaf mtu { type uint16; } }
    list slot { key "num"; leaf num { type uint32; } leaf mtu { type uint16; } }
    list interface {
      key "type interface-id";
      leaf type { type string; }
      leaf interface-id { type string; }
      leaf mtu { type uint16; }
      leaf description { type string; }
    }
    list route {
      key "af prefix nh-id";
      leaf af { type string; }
      leaf prefix { type string; }
      leaf nh-id { type uint16; }
      leaf metric { type uint32; }
    }
  } }
}
"#;

        fn schema() -> Arc<YangContext> {
            static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
            SCHEMA
                .get_or_init(|| {
                    Arc::new(
                        ContextBuilder::new()
                            .add_module_text(YANG, FormatSource::Yang)
                            .and_then(ContextBuilder::compile)
                            .unwrap_or_else(|e| panic!("invalid test schema: {e}")),
                    )
                })
                .clone()
        }

        fn tree() -> DataTree {
            let mut a = DataTree::new(schema());
            a.define_text(
                &nos_data::path::DataPath::parse("/ex-cli:ex/top/name").unwrap(),
                "R1",
            )
            .unwrap();
            let item = nos_data::path::DataPath::parse("/ex-cli:ex/top/item[id='a']").unwrap();
            a.create(&item).unwrap();
            a.define_text(
                &nos_data::path::DataPath::parse("/ex-cli:ex/top/item[id='a']/mtu").unwrap(),
                "1400",
            )
            .unwrap();
            for number in ["1", "2"] {
                let line = format!("/ex-cli:ex/top/slot[num='{number}']");
                a.create(&nos_data::path::DataPath::parse(&line).unwrap())
                    .unwrap();
            }
            a
        }

        fn error<'a, T: Send + 'a>() -> FutureCore<'a, T> {
            Box::pin(std::future::ready(Err(NorthError::Usage {
                message: "refusal test".to_owned(),
            })))
        }

        #[derive(Default)]
        struct SpyState {
            candidate: Option<DataTree>,
            running: Option<DataTree>,
            distinct_running: bool,
            dry_run_plan_text: Option<String>,
            multiline_error: bool,
            devices: Vec<DeviceId>,
            calls: Vec<&'static str>,
            modifications: Vec<NorthboundModification>,
            refuse: bool,
            validation_failure: bool,
            read_failure: bool,
            concurrent: bool,
            refuse_third: bool,
            cancellations: usize,
            terminated_items: usize,
        }

        struct SpyCore {
            state: Mutex<SpyState>,
        }
        impl SpyCore {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    state: Mutex::new(SpyState {
                        candidate: Some(tree()),
                        running: Some(tree()),
                        ..SpyState::default()
                    }),
                })
            }
            fn g(&self) -> std::sync::MutexGuard<'_, SpyState> {
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            }
            fn value(&self, path: &str) -> Option<String> {
                let e = self.g();
                let c = nos_data::path::DataPath::parse(path).ok()?;
                e.candidate
                    .as_ref()?
                    .obtain(&c)?
                    .value()
                    .map(|v| v.canonical_form())
            }
            fn value_running(&self, path: &str) -> Option<String> {
                let e = self.g();
                let c = nos_data::path::DataPath::parse(path).ok()?;
                e.running
                    .as_ref()?
                    .obtain(&c)?
                    .value()
                    .map(|v| v.canonical_form())
            }
            fn path_error() -> NorthError {
                NorthError::Protocol {
                    error_type: crate::errors::ErrorType::Application,
                    label: crate::errors::ErrorLabel::InvalidValue,
                    path: Some("/ex-cli:ex/top/name".to_owned()),
                    message: "invalid value".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                }
            }
            fn values(&self, path_prefix: &str) -> Vec<String> {
                self.g()
                    .candidate
                    .as_ref()
                    .into_iter()
                    .flat_map(|a| a.browse())
                    .filter_map(|(c, v)| {
                        c.to_string()
                            .starts_with(path_prefix)
                            .then(|| v.value().map(|value| value.canonical_form()))
                            .flatten()
                    })
                    .collect()
            }
        }

        struct AuthSpy;
        impl Authenticator for AuthSpy {
            fn verify_password(
                &self,
                _: &str,
                _: &str,
                _: IpAddr,
                _: Listener,
            ) -> Result<Identity, NorthError> {
                Err(NorthError::Usage {
                    message: "unused".into(),
                })
            }
            fn verify_public_key(
                &self,
                _: &str,
                _: &str,
                _: IpAddr,
                _: Listener,
            ) -> Result<Identity, NorthError> {
                Err(NorthError::Usage {
                    message: "unused".into(),
                })
            }
            fn identity_from_certificate(
                &self,
                _: &[u8],
                _: IpAddr,
                _: Listener,
            ) -> Result<Identity, NorthError> {
                Err(NorthError::Usage {
                    message: "unused".into(),
                })
            }
        }

        impl Core for SpyCore {
            fn schema_server(&self) -> Arc<YangContext> {
                schema()
            }
            fn schema_device(&self, _: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
                Box::pin(std::future::ready(Ok(schema())))
            }
            fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
                Box::pin(std::future::ready(Ok(self.g().devices.clone())))
            }
            fn packages_state(&self) -> FutureCore<'_, Vec<crate::commands::PackageSummary>> {
                Box::pin(std::future::ready(Ok(vec![
                    crate::commands::PackageSummary {
                        name: "alpha".to_owned(),
                        version: "1.0".to_owned(),
                        active: true,
                        error: None,
                        warnings: Vec::new(),
                        components: Vec::new(),
                    },
                ])))
            }
            fn package_detail(&self, name: &str) -> FutureCore<'_, Option<String>> {
                let detail = (name == "alpha")
                    .then(|| "Package: alpha\nVersion: 1.0\nStatus: active".to_owned());
                Box::pin(std::future::ready(Ok(detail)))
            }
            fn list_inventory(
                &self,
                _: &Identity,
            ) -> FutureCore<'_, Vec<crate::tls::DeviceSummary>> {
                let row = |name: &str, address: &str, port: u16, profile: &str| {
                    crate::tls::DeviceSummary {
                        id: DeviceId::new(name).unwrap(),
                        address: Some(address.to_owned()),
                        port: Some(port),
                        profile: Some(profile.to_owned()),
                        sync: None,
                    }
                };
                Box::pin(std::future::ready(Ok(vec![
                    row("nos-low-1", "172.31.252.3", 830, "nos-lower"),
                    row("sim-a1", "172.31.252.11", 2830, "j10-sim"),
                ])))
            }
            fn read_config(
                &self,
                _: &Identity,
                datastore: Datastore,
                _: &NorthboundTarget,
                _: ReadVersion,
            ) -> FutureCore<'_, Option<DataTree>> {
                let mut e = self.g();
                e.calls.push("lire_config");
                if e.read_failure {
                    if e.multiline_error {
                        return Box::pin(std::future::ready(Err(NorthError::Protocol {
                            error_type: crate::errors::ErrorType::Application,
                            label: crate::errors::ErrorLabel::InvalidValue,
                            path: Some("/ex-cli:ex/top/name".to_owned()),
                            message: "first error line\nsecond error line".to_owned(),
                            app_tag: None,
                            info: Vec::new(),
                        })));
                    }
                    return Box::pin(std::future::ready(Err(Self::path_error())));
                }
                let tree = if e.distinct_running && datastore == Datastore::Running {
                    e.running.clone()
                } else {
                    e.candidate.clone()
                };
                Box::pin(std::future::ready(Ok(tree)))
            }
            fn read_state(
                &self,
                _: &Identity,
                _: &NorthboundTarget,
            ) -> FutureCore<'_, Option<DataTree>> {
                Box::pin(std::future::ready(Ok(None)))
            }
            fn prepare_plan(
                &self,
                _: &Identity,
                _: Vec<NorthboundModification>,
            ) -> FutureCore<'_, NorthPlan> {
                self.g().calls.push("preparer_plan");
                error()
            }
            fn prepare_candidate_plan(&self, _: &Identity) -> FutureCore<'_, NorthPlan> {
                let mut e = self.g();
                e.calls.push("preparer_plan_candidate");
                if e.dry_run_plan_text.is_some() {
                    let desired = e
                        .candidate
                        .clone()
                        .unwrap_or_else(|| DataTree::new(schema()));
                    let difference = nos_data::diff::diff(&desired, &desired).expect("diff");
                    let device = DeviceId::new("sros1").expect("id");
                    let plan = nos_txn::plan::Plan {
                        id: nos_txn::tracked::IdTransaction::from_value(1),
                        device: device.clone(),
                        version_base: nos_store::engine::CommitNumber(1),
                        target: nos_data::tree::IdDatastore::Running,
                        revision_sent: difference.in_revision(nos_data::merge::Deletion::Delete),
                        difference,
                        desired: desired.clone(),
                        load: Vec::new(),
                        steps: Vec::new(),
                        fingerprint: nos_txn::plan::PlanFingerprint::from_bytes([0; 32]),
                        default_operation: DefaultOperation::Merge,
                        fingerprint_schema: desired.fingerprint_schema(),
                        defaults_mode: nos_data::defaults::DefaultMode::Explicit,
                    };
                    return Box::pin(std::future::ready(Ok(NorthPlan {
                        fingerprint: plan.fingerprint,
                        devices: vec![device],
                        empty: false,
                        plan,
                    })));
                }
                Box::pin(std::future::ready(Err(Self::path_error())))
            }
            fn apply_plan(
                &self,
                _: &Identity,
                plan: &NorthPlan,
                options: &NorthCommitOptions,
            ) -> FutureCore<'_, NorthboundCommitResult> {
                let mut e = self.g();
                e.calls.push("appliquer_plan");
                if options.without_effect
                    && let Some(text) = e.dry_run_plan_text.clone()
                {
                    return Box::pin(std::future::ready(Ok(NorthboundCommitResult {
                        transaction: plan.plan.id,
                        queue_id: None,
                        version: None,
                        plan_text: Some(text),
                    })));
                }
                error()
            }
            fn modify_candidate(
                &self,
                _: &Identity,
                modifications: Vec<NorthboundModification>,
            ) -> FutureCore<'_, ()> {
                let mut e = self.g();
                e.calls.push("modifier_candidate");
                if e.refuse {
                    return Box::pin(std::future::ready(Err(Self::path_error())));
                }
                if e.concurrent {
                    if let Some(tree) = e.candidate.as_mut() {
                        let path = nos_data::path::DataPath::parse("/ex-cli:ex/top/description")
                            .expect("concurrent change path");
                        let _ = tree.define_text(&path, "concurrent");
                    }
                    e.concurrent = false;
                }
                if e.refuse_third
                    && e.calls
                        .iter()
                        .filter(|call| **call == "modifier_candidate")
                        .count()
                        == 3
                {
                    return error();
                }
                if let Some(tree) = e.candidate.as_mut() {
                    for m in &modifications {
                        if let ModificationTarget::Edition(ed) = &m.target
                            && let Err(err) = apply_edition(tree, ed, DefaultOperation::Merge)
                        {
                            return Box::pin(std::future::ready(Err(NorthError::Data(Box::new(
                                err,
                            )))));
                        }
                    }
                }
                e.modifications.extend(modifications);
                Box::pin(std::future::ready(Ok(())))
            }
            fn validate(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
                self.g().calls.push("valider");
                if self.g().validation_failure {
                    Box::pin(std::future::ready(Err(NorthError::Protocol {
                        error_type: crate::errors::ErrorType::Application,
                        label: crate::errors::ErrorLabel::InvalidValue,
                        path: Some("/ex-cli:ex/top/name".to_owned()),
                        message: "invalid value".to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    })))
                } else {
                    Box::pin(std::future::ready(Ok(())))
                }
            }
            fn cancel_candidate(&self, _: &Identity) -> FutureCore<'_, ()> {
                self.g().cancellations += 1;
                Box::pin(std::future::ready(Ok(())))
            }
            fn set_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn release_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn session_terminated(&self, _: u32) -> FutureCore<'_, ()> {
                self.g().terminated_items += 1;
                Box::pin(std::future::ready(Ok(())))
            }
            fn holding_lock(
                &self,
                _: Datastore,
            ) -> FutureCore<'_, Option<crate::tls::NorthboundLock>> {
                Box::pin(std::future::ready(Ok(None)))
            }
            fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
                Box::pin(std::future::ready(Ok(None)))
            }
            fn confirm(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn cancel_confirmation(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn execute_operation(
                &self,
                _: &Identity,
                _: Option<&DeviceId>,
                _: OperationTree,
            ) -> FutureCore<'_, Option<OperationTree>> {
                Box::pin(std::future::ready(Ok(None)))
            }
            fn source_module(&self, _: &str, _: Option<&str>) -> FutureCore<'_, String> {
                Box::pin(std::future::ready(Ok(String::new())))
            }
            fn history_log(&self, _: &Identity, _: usize) -> FutureCore<'_, Vec<CommitSummary>> {
                Box::pin(std::future::ready(Ok(Vec::new())))
            }
            fn authorize(
                &self,
                _: &Identity,
                _: AccessAction,
                _: &NorthboundTarget,
            ) -> Result<(), NorthError> {
                Ok(())
            }
        }

        fn session() -> (SessionCli, Arc<SpyCore>) {
            session_with_lines(24)
        }

        fn session_with_lines(lines: u16) -> (SessionCli, Arc<SpyCore>) {
            let core = SpyCore::new();
            let context = Arc::new(ListenersContext::new(
                core.clone(),
                Arc::new(AuthSpy),
                ListenerLimits::default(),
            ));
            let identity = Identity::new_value(
                "alice",
                Method::Password,
                IpAddr::from([127, 0, 0, 1]),
                Listener::Cli,
            )
            .with_session(1);
            let info = InfoSession {
                id: 1,
                identity,
                opened_at: Timestamp(0),
                rpc_received: 0,
                rpc_in_error: 0,
            };
            let terminal = TerminalParameters {
                lines,
                ..TerminalParameters::by_default()
            };
            (SessionCli::new_value(context, info, terminal), core)
        }

        async fn send(s: &mut SessionCli, b: &[u8]) -> String {
            String::from_utf8_lossy(&s.receive_bytes(b).await.bytes).into_owned()
        }

        #[tokio::test]
        async fn show_devices_list_writes_name_address_port_and_profile() {
            let (mut s, c) = session();

            let output = send(&mut s, b"show devices list\r").await;

            for expected in [
                "NAME",
                "ADDRESS",
                "PORT",
                "PROFILE",
                "nos-low-1",
                "172.31.252.3",
                "830",
                "nos-lower",
                "sim-a1",
                "172.31.252.11",
                "2830",
                "j10-sim",
            ] {
                assert!(output.contains(expected), "{expected} missing: {output:?}");
            }
            assert!(!output.contains("Error"), "{output:?}");
            assert!(c.g().calls.is_empty(), "no configuration read");
            // Same command from the configuration mode, with `do`.
            send(&mut s, b"configure\r").await;
            let output = send(&mut s, b"do show devices list\r").await;
            assert!(output.contains("sim-a1"), "{output:?}");
        }

        #[tokio::test]
        async fn show_device_displays_its_inventory_details() {
            let (mut s, _) = session();

            let output = send(&mut s, b"show devices device sim-a1\r").await;

            for expected in ["device sim-a1", "172.31.252.11", "2830", "j10-sim"] {
                assert!(output.contains(expected), "{expected} missing: {output:?}");
            }
            assert!(!output.contains("access denied"), "{output:?}");
        }

        #[tokio::test]
        async fn show_configuration_displays_running_tree_of_core() {
            let (mut s, c) = session();

            let output = send(&mut s, b"show configuration\r").await;

            assert!(output.contains("R1"), "configuration missing: {output:?}");
            assert!(c.g().calls.contains(&"lire_config"));
        }

        #[tokio::test]
        async fn show_device_configuration_limits_path_in_all_renderers() {
            let (mut s, _) = session();

            let count = send(
                &mut s,
                b"show configuration devices device sim-a1 config ex top name | count\r",
            )
            .await;
            assert!(
                count.contains("4"),
                "expected header and three path nodes: {count:?}"
            );
            assert!(
                !count.contains("slot"),
                "count must not include the device tree: {count:?}"
            );

            let curly = send(
                &mut s,
                b"show configuration devices device sim-a1 config ex top name | display curly-braces\r",
            )
            .await;
            assert!(
                curly.contains("name R1"),
                "requested subtree missing: {curly:?}"
            );
            assert!(
                !curly.contains("slot"),
                "unrequested subtree leaked: {curly:?}"
            );

            let missing = send(
                &mut s,
                b"show configuration devices device sim-a1 config ex top slot 99\r",
            )
            .await;
            assert!(
                !missing.contains("\r\ndevices device sim-a1 config"),
                "missing path must not print a device header: {missing:?}"
            );
        }

        #[tokio::test]
        async fn show_from_device_configuration_submode_keeps_the_requested_scope() {
            let (mut s, _) = session();
            send(&mut s, b"configure\r").await;
            send(&mut s, b"devices device sim-a1 config\r").await;

            let output = send(&mut s, b"show ex top name\r").await;

            assert!(
                output.contains("devices device sim-a1 config"),
                "device path header missing: {output:?}"
            );
            assert!(
                output.contains("name R1"),
                "requested leaf missing: {output:?}"
            );
            assert!(
                !output.contains("slot 1"),
                "unrequested list entry leaked: {output:?}"
            );
        }

        #[tokio::test]
        async fn rendered_style_c_configuration_round_trips_through_paste() {
            let (mut s, c) = session();
            send(&mut s, b"configure\r").await;
            let rendered = rendered_cli(&tree(), None);
            let pasted = format!("\x1b[200~{rendered}\x1b[201~\r");

            let output = send(&mut s, pasted.as_bytes()).await;

            assert!(
                !output.contains("Error:"),
                "style-C paste failed: {output:?}"
            );
            assert_eq!(c.value("/ex-cli:ex/top/name").as_deref(), Some("R1"));
            assert_eq!(c.values("/ex-cli:ex/top/item[id='a']/mtu"), ["1400"]);
        }

        #[tokio::test]
        async fn commit_and_quit_operational_is_refused_by_session() {
            let (mut s, c) = session();
            send(&mut s, b"configure\rex top name R2\r\x1a").await;
            let out = send(&mut s, b"commit and-quit\r").await;
            assert!(out.contains("command reserved for configuration mode"));
            assert_eq!(
                c.g()
                    .calls
                    .iter()
                    .filter(|a| a.starts_with("preparer"))
                    .count(),
                0
            );
            assert_eq!(c.value("/ex-cli:ex/top/name").as_deref(), Some("R2"));
            assert_eq!(
                c.value_running("/ex-cli:ex/top/name").as_deref(),
                Some("R1")
            );
        }

        #[tokio::test]
        async fn commit_and_quit_guards_configuration_after_core_refusal() {
            let (mut s, c) = session();
            send(&mut s, b"configure\rex top name R2\r").await;
            let out = send(&mut s, b"commit and-quit\r").await;
            assert!(out.contains("Error: invalid value (/ex-cli:ex/top/name)"));
            assert_eq!(s.prompt(), "nos(config)# ");
            assert_eq!(c.value("/ex-cli:ex/top/name").as_deref(), Some("R2"));
        }

        #[tokio::test]
        async fn logout_terminated_without_cancelling_candidate() {
            let (mut s, c) = session();
            send(&mut s, b"configure\rex top name R2\r").await;
            let out = send(&mut s, b"logout\r").await;
            assert!(out.contains("Uncommitted changes remain in candidate."));
            assert_eq!(c.value("/ex-cli:ex/top/name").as_deref(), Some("R2"));
            assert_eq!(c.g().cancellations, 0);
            assert_eq!(c.g().terminated_items, 1);
            let (mut sans_changement, _) = session();
            let out = send(&mut sans_changement, b"logout\r").await;
            assert!(!out.contains("Uncommitted changes"));
        }

        #[tokio::test]
        async fn commands_configuration_refused_in_operational_mode() {
            let (mut s, c) = session();
            for cmd in [
                "delete ex top name",
                "copy ex top name R3",
                "rename ex top name R3",
                "insert ex top item first",
                "move ex top item first",
                "revert",
                "revert ex top name",
                "top",
                "validate",
                "commit check",
                "abort",
            ] {
                let out = send(&mut s, format!("{cmd}\r").as_bytes()).await;
                assert!(
                    out.contains("reserved for configuration mode"),
                    "{cmd}: {out}"
                );
            }
            assert_eq!(c.g().calls.len(), 0);
        }

        #[tokio::test]
        async fn sequence_csi_incomplete_processes_entry() {
            let (mut s, _) = session();
            send(&mut s, b"configure\x1b[").await;
            send(&mut s, b"\r").await;
            assert_eq!(s.prompt(), "nos(config)# ");
        }

        #[tokio::test]
        async fn ss3_and_csi_unknown_not_inserted() {
            let (mut s, _) = session();
            send(&mut s, b"abc").await;
            let a = send(&mut s, b"\x1b[D").await;
            let (mut ss3, _) = session();
            send(&mut ss3, b"abc").await;
            let b = send(&mut ss3, b"\x1bOD").await;
            assert_eq!(a.as_bytes(), b"\x1b[D");
            assert_eq!(b.as_bytes(), b"\x1b[D");
            let (mut del, _) = session();
            send(&mut del, b"\x1b[3~configure\r").await;
            assert_eq!(del.prompt(), "nos(config)# ");
            assert!(!del.line.contains("3~"));
        }

        #[tokio::test]
        async fn key_esc_then_enter_reprocessed() {
            let (mut s, _) = session();
            send(&mut s, b"configure\x1b").await;
            send(&mut s, b"\r").await;
            assert_eq!(s.prompt(), "nos(config)# ");
            let (mut combined, _) = session();
            send(&mut combined, b"configure\x1b\r").await;
            assert_eq!(combined.prompt(), "nos(config)# ");
        }

        #[tokio::test]
        async fn utf8_incomplete_is_signaled_and_input_continues() {
            let (mut s, _) = session();
            let out = send(&mut s, b"configure\xc3\r").await;
            assert!(out.contains("incomplete UTF-8 sequence"));
            assert_eq!(s.prompt(), "nos(config)# ");
            let (mut multibyte, c) = session();
            send(&mut multibyte, b"configure\r").await;
            send(&mut multibyte, b"ex top description \xc3").await;
            send(&mut multibyte, b"\xa9\r").await;
            assert_eq!(c.value("/ex-cli:ex/top/description").as_deref(), Some("é"));
            let (mut emoji, c_emoji) = session();
            send(&mut emoji, "configure\rex top description 😀\r".as_bytes()).await;
            assert_eq!(
                c_emoji.value("/ex-cli:ex/top/description").as_deref(),
                Some("😀")
            );
            let invalid = send(&mut emoji, b"\xff").await;
            assert!(invalid.contains("invalid"));
        }

        #[tokio::test]
        async fn paste_bracketed_applies_command() {
            let (mut s, c) = session();
            send(&mut s, b"configure\r").await;
            send(&mut s, b"\x1b[200~ex top name R9\x1b[201~\r").await;
            assert_eq!(c.value("/ex-cli:ex/top/name").as_deref(), Some("R9"));
        }

        #[tokio::test]
        async fn paste_without_end_marker_may_follow_command() {
            let (mut s, _) = session();
            send(&mut s, b"\x1b[200~").await;
            send(&mut s, b"configure\r").await;
            assert_eq!(s.prompt(), "nos(config)# ");
            let (mut cancelled, _) = session();
            send(&mut cancelled, b"\x1b[200~abc\x03configure\r").await;
            assert_eq!(cancelled.prompt(), "nos(config)# ");
            let (mut bulk, _) = session();
            send(&mut bulk, b"\x1b[200~").await;
            let payload = vec![b'a'; 1_048_577];
            let start = std::time::Instant::now();
            let out = bulk.receive_bytes(&payload).await;
            let duration = start.elapsed();
            eprintln!(
                "paste measure 1 048 577 bytes: {:.3} ms",
                duration.as_secs_f64() * 1_000.0
            );
            assert!(String::from_utf8_lossy(&out.bytes).contains("paste too large"));
            assert!(!out.close);
            send(&mut bulk, b"configure\r").await;
            assert_eq!(bulk.prompt(), "nos(config)# ");
        }

        #[tokio::test]
        async fn pagination_q_erases_pages_without_inserting_q_and_other_keys_inserted() {
            let (mut s, c) = session_with_lines(6);
            {
                let mut g = c.g();
                let tree = g.candidate.as_mut().expect("prepared candidate");
                for n in 3..20 {
                    let path = format!("/ex-cli:ex/top/slot[num='{n}']");
                    tree.create(&nos_data::path::DataPath::parse(&path).unwrap())
                        .unwrap();
                }
            }
            let out = send(&mut s, b"show running-config\r").await;
            assert!(out.contains("--More--"));
            send(&mut s, b"q").await;
            assert!(s.next_pages.is_empty());
            assert!(s.line.is_empty());
            send(&mut s, b"configure\r").await;
            assert_eq!(s.prompt(), "nos(config)# ");

            let (mut x, c) = session_with_lines(6);
            {
                let mut g = c.g();
                let tree = g.candidate.as_mut().expect("prepared candidate");
                for n in 3..20 {
                    let path = format!("/ex-cli:ex/top/slot[num='{n}']");
                    tree.create(&nos_data::path::DataPath::parse(&path).unwrap())
                        .unwrap();
                }
            }
            send(&mut x, b"show running-config\r").await;
            assert!(!x.next_pages.is_empty());
            send(&mut x, b"x").await;
            assert!(x.next_pages.is_empty());
            assert_eq!(x.line, "x");
        }

        #[tokio::test]
        async fn history_after_ctrl_z_does_not_panic() {
            // Orchestrator patch: configuration history position read in the
            // operational history after Ctrl-Z (index out of bounds, panic).
            let (mut s, _) = session();
            send(&mut s, b"configure\r").await;
            send(&mut s, b"foo1\rfoo2\rfoo3\rfoo4\rfoo5\r").await;
            send(&mut s, b"\x1b[A").await;
            send(&mut s, b"\x1b[A").await;
            send(&mut s, b"\x1a").await;
            send(&mut s, b"\x1b[A").await;
            assert_eq!(s.line, "configure");
            assert_eq!(s.index_history, Some(0));
        }

        #[tokio::test]
        async fn history_climbs_to_old_commands() {
            let (mut s, _) = session();
            send(&mut s, b"foo1\rfoo2\r").await;
            send(&mut s, b"\x1b[A").await;
            send(&mut s, b"\x1b[A").await;
            assert_eq!(s.line, "foo1");
            send(&mut s, b"\x1b[B").await;
            assert_eq!(s.line, "foo2");
        }

        #[tokio::test]
        async fn history_bounds_lines_and_omits_secrets() {
            let (mut s, _) = session();
            for n in 0..150 {
                send(&mut s, format!("cmd{n}\r").as_bytes()).await;
            }
            assert_eq!(s.history_operational.len(), HISTORY_MAX);
            let long = format!("{}\r", "a".repeat(5_000));
            send(&mut s, long.as_bytes()).await;
            send(
                &mut s,
                b"foo password hunter2\rfoo enable-password x\rfoo api_key x\r",
            )
            .await;
            let history_log = s.history_operational.join("\n");
            assert!(!history_log.contains("hunter2"));
            assert!(!history_log.contains("enable-password"));
            assert!(!history_log.contains("api_key"));
            send(&mut s, b"\x1b[A").await;
            assert_eq!(s.line.len(), HISTORY_LINE_MAX);
            assert!(s.line.ends_with('…'));
        }

        #[tokio::test]
        async fn commit_check_error_display_and_path() {
            let (mut s, c) = session();
            c.g().validation_failure = true;
            send(&mut s, b"configure\r").await;
            let out = send(&mut s, b"commit check\r").await;
            assert!(out.contains("invalid value"));
            assert!(out.contains("/ex-cli:ex/top/name"));
            assert!(!out.contains("Protocole"));
        }

        #[tokio::test]
        async fn modify_commit_and_show_errors_display_the_path() {
            let (mut modify, c_modifier) = session();
            c_modifier.g().refuse = true;
            send(&mut modify, b"configure\r").await;
            let output_modify = send(&mut modify, b"ex top name R2\r").await;
            assert!(output_modify.contains("invalid value (/ex-cli:ex/top/name)"));
            assert!(!output_modify.contains("Protocole"));

            let (mut commit, _) = session();
            send(&mut commit, b"configure\r").await;
            let commit_output = send(&mut commit, b"commit\r").await;
            assert!(commit_output.contains("invalid value (/ex-cli:ex/top/name)"));
            assert!(!commit_output.contains("Protocole"));

            let (mut show, c_show) = session();
            c_show.g().read_failure = true;
            let show_output = send(&mut show, b"show running-config\r").await;
            assert!(show_output.contains("invalid value (/ex-cli:ex/top/name)"));
            assert!(!show_output.contains("Protocole"));
        }

        #[tokio::test]
        async fn empty_entry_after_absent_removal_does_not_modify_candidate() {
            let (mut s, c) = session();
            send(&mut s, b"configure\r").await;
            let out = send(&mut s, b"delete ex top description\r").await;
            assert!(
                c.g().modifications.is_empty(),
                "output={out:?}, calls={:?}",
                c.g().calls
            );
        }

        #[tokio::test]
        async fn simple_leaf_replacement_keeps_value() {
            let (mut s, c) = session();
            send(&mut s, b"configure\rex top name R2\r").await;
            assert_eq!(c.value("/ex-cli:ex/top/name").as_deref(), Some("R2"));
            assert!(matches!(
                c.g().modifications[0].target,
                ModificationTarget::Edition(_)
            ));
        }

        #[tokio::test]
        async fn leaf_list_keeps_two_successive_values() {
            let (mut s, c) = session();
            send(&mut s, b"configure\r").await;
            send(&mut s, b"ex top\r").await;
            send(&mut s, b"tags first\r").await;
            let out = send(&mut s, b"tags second\r").await;
            assert_eq!(
                c.values("/ex-cli:ex/top/tags"),
                vec!["first", "second"],
                "output={out:?}, calls={:?}",
                c.g().calls
            );
            assert!(
                c.g()
                    .modifications
                    .iter()
                    .all(|m| matches!(m.target, ModificationTarget::Edition(_)))
            );
        }

        #[tokio::test]
        async fn device_target_modified_with_edit_and_preserves_concurrency() {
            let (mut s, c) = session();
            c.g().concurrent = true;
            send(&mut s, b"configure\r").await;
            let out = send(&mut s, b"devices device sim-r1 config ex top name R2\r").await;
            assert!(!out.contains("Error:"), "{out}");
            let id = DeviceId::new("sim-r1").expect("id de test");
            let g = c.g();
            assert_eq!(g.modifications.len(), 1);
            assert_eq!(g.modifications[0].device.as_ref(), Some(&id));
            assert!(matches!(
                g.modifications[0].target,
                ModificationTarget::Edition(_)
            ));
            drop(g);
            assert_eq!(c.value("/ex-cli:ex/top/name").as_deref(), Some("R2"));
            assert_eq!(
                c.value("/ex-cli:ex/top/description").as_deref(),
                Some("concurrent")
            );
        }

        #[tokio::test]
        async fn multiple_targets_continue_after_denial_of_target() {
            let (mut s, c) = session();
            c.g().refuse_third = true;
            send(&mut s, b"configure\r").await;
            let analysis = s.parse("ex top slot 1,2,99 mtu 1400").await;
            assert!(
                matches!(analysis, Ok(CliCommand::MultipleTargets { .. })),
                "{analysis:?}"
            );
            let out = send(&mut s, b"ex top slot 1,2,99 mtu 1400\r").await;
            assert!(out.contains("Error: refusal test"), "{out}");
            assert_eq!(
                c.value("/ex-cli:ex/top/slot[num='1']/mtu").as_deref(),
                Some("1400")
            );
            assert_eq!(
                c.value("/ex-cli:ex/top/slot[num='2']/mtu").as_deref(),
                Some("1400")
            );
            assert_eq!(c.g().modifications.len(), 2);
        }

        #[tokio::test]
        async fn device_actions_returned_as_edits() {
            let (mut s, c) = session();
            send(&mut s, b"configure\r").await;
            let id = DeviceId::new("sim-r1").expect("id de test");
            for command in [
                "copy devices device sim-r1 config ex top item a b",
                "rename devices device sim-r1 config ex top item a c",
                "insert devices device sim-r1 config ex top item a first",
                "move devices device sim-r1 config ex top item a last",
                "delete devices device sim-r1 config ex top item a",
            ] {
                let prior = c.g().modifications.len();
                let out = send(&mut s, format!("{command}\r").as_bytes()).await;
                assert!(!out.contains("Error:"), "{command}: {out}");
                let g = c.g();
                assert_eq!(g.modifications.len(), prior + 1, "{command}");
                let modification = &g.modifications[prior];
                assert_eq!(modification.device.as_ref(), Some(&id));
                assert!(matches!(
                    modification.target,
                    ModificationTarget::Edition(_)
                ));
            }
            // `revert` of a node already equal to `running`: nothing is sent (orchestrator patch).
            let prior = c.g().modifications.len();
            let out = send(&mut s, b"revert devices device sim-r1 config ex top name\r").await;
            assert!(!out.contains("Error:"), "{out}");
            assert_eq!(c.g().modifications.len(), prior);
        }

        #[tokio::test]
        async fn modify_actions_keep_target_device() {
            let (mut s, c) = session();
            send(&mut s, b"configure\r").await;
            let id = DeviceId::new("sim-r1").expect("id de test");
            for command in [
                "copy devices device sim-r1 config ex top item a b",
                "rename devices device sim-r1 config ex top item a c",
                "insert devices device sim-r1 config ex top item e first",
                "move devices device sim-r1 config ex top item a last",
                "delete devices device sim-r1 config ex top item a",
            ] {
                let prior = c.g().modifications.len();
                let out = send(&mut s, format!("{command}\r").as_bytes()).await;
                assert!(!out.contains("Error:"), "{command}: {out}");
                let g = c.g();
                assert_eq!(g.modifications.len(), prior + 1, "{command}: {out}");
                let modification = &g.modifications[prior];
                assert_eq!(modification.device.as_ref(), Some(&id));
                assert!(matches!(
                    modification.target,
                    ModificationTarget::Edition(_)
                ));
            }
            // `revert` of a node already equal to `running`: nothing is sent (orchestrator patch).
            let prior = c.g().modifications.len();
            let out = send(&mut s, b"revert devices device sim-r1 config ex top name\r").await;
            assert!(!out.contains("Error:"), "{out}");
            assert_eq!(c.g().modifications.len(), prior);
        }

        fn session_with_size(columns: u16, lines: u16) -> (SessionCli, Arc<SpyCore>) {
            let core = SpyCore::new();
            let context = Arc::new(ListenersContext::new(
                core.clone(),
                Arc::new(AuthSpy),
                ListenerLimits::default(),
            ));
            let identity = Identity::new_value(
                "alice",
                Method::Password,
                IpAddr::from([127, 0, 0, 1]),
                Listener::Cli,
            )
            .with_session(1);
            let info = InfoSession {
                id: 1,
                identity,
                opened_at: Timestamp(0),
                rpc_received: 0,
                rpc_in_error: 0,
            };
            let terminal = TerminalParameters {
                type_terminal: "xterm-256color".to_owned(),
                columns,
                lines,
            };
            (SessionCli::new_value(context, info, terminal), core)
        }

        fn assert_no_bare_lf(bytes: &[u8], context: &str) {
            for (idx, &b) in bytes.iter().enumerate() {
                if b == b'\n' {
                    assert!(
                        idx > 0 && bytes[idx - 1] == b'\r',
                        "{context}: bare LF at byte {idx} in {:?}",
                        String::from_utf8_lossy(bytes)
                    );
                }
            }
            assert!(
                !bytes.windows(3).any(|w| w == b"\r\r\n"),
                "{context}: doubled CR before LF in {:?}",
                String::from_utf8_lossy(bytes)
            );
        }

        /// Minimal VT100/xterm screen simulator (`am` + `xenl` pending wrap) for asserting
        /// exact in-place rendering of editing and history navigation byte streams.
        struct ScreenSim {
            width: usize,
            rows: Vec<Vec<char>>,
            row: usize,
            col: usize,
            pending_wrap: bool,
        }

        impl ScreenSim {
            fn new(width: usize) -> Self {
                Self {
                    width,
                    rows: vec![vec![' '; width]],
                    row: 0,
                    col: 0,
                    pending_wrap: false,
                }
            }

            fn ensure_row(&mut self, r: usize) {
                while self.rows.len() <= r {
                    self.rows.push(vec![' '; self.width]);
                }
            }

            fn feed(&mut self, bytes: &[u8]) {
                let text = String::from_utf8_lossy(bytes);
                let chars: Vec<char> = text.chars().collect();
                let mut i = 0;
                while i < chars.len() {
                    match chars[i] {
                        '\r' => {
                            self.col = 0;
                            self.pending_wrap = false;
                            i += 1;
                        }
                        '\n' => {
                            self.row += 1;
                            self.pending_wrap = false;
                            self.ensure_row(self.row);
                            i += 1;
                        }
                        '\x1b' if chars.get(i + 1) == Some(&'[') => {
                            i += 2;
                            let mut param = String::new();
                            while i < chars.len()
                                && !(chars[i].is_ascii_alphabetic() || chars[i] == '~')
                            {
                                param.push(chars[i]);
                                i += 1;
                            }
                            let cmd = chars.get(i).copied().unwrap_or('\0');
                            i += 1;
                            let n = param.parse::<usize>().unwrap_or(1).max(1);
                            match cmd {
                                'A' => {
                                    self.row = self.row.saturating_sub(n);
                                    self.pending_wrap = false;
                                }
                                'B' => {
                                    self.row = self.row.saturating_add(n);
                                    self.ensure_row(self.row);
                                    self.pending_wrap = false;
                                }
                                'C' => {
                                    self.col = (self.col + n).min(self.width.saturating_sub(1));
                                    self.pending_wrap = false;
                                }
                                'D' => {
                                    self.col = self.col.saturating_sub(n);
                                    self.pending_wrap = false;
                                }
                                'K' => {
                                    self.ensure_row(self.row);
                                    for c in self.col..self.width {
                                        self.rows[self.row][c] = ' ';
                                    }
                                    self.pending_wrap = false;
                                }
                                'J' => {
                                    if param == "2" {
                                        self.rows = vec![vec![' '; self.width]];
                                    } else {
                                        self.ensure_row(self.row);
                                        for c in self.col..self.width {
                                            self.rows[self.row][c] = ' ';
                                        }
                                        for r in (self.row + 1)..self.rows.len() {
                                            for c in 0..self.width {
                                                self.rows[r][c] = ' ';
                                            }
                                        }
                                    }
                                    self.pending_wrap = false;
                                }
                                'H' => {
                                    self.row = 0;
                                    self.col = 0;
                                    self.pending_wrap = false;
                                }
                                _ => {}
                            }
                        }
                        ch => {
                            if self.pending_wrap {
                                self.row += 1;
                                self.col = 0;
                                self.pending_wrap = false;
                                self.ensure_row(self.row);
                            }
                            self.ensure_row(self.row);
                            self.rows[self.row][self.col] = ch;
                            if self.col + 1 >= self.width {
                                self.pending_wrap = true;
                            } else {
                                self.col += 1;
                            }
                            i += 1;
                        }
                    }
                }
            }

            fn non_empty_text(&self) -> String {
                let mut out = String::new();
                for r in &self.rows {
                    let s: String = r.iter().collect();
                    let trimmed = s.trim_end();
                    if !trimmed.is_empty() {
                        out.push_str(trimmed);
                    }
                }
                out
            }

            fn non_empty_row_count(&self) -> usize {
                self.rows
                    .iter()
                    .filter(|r| r.iter().any(|c| *c != ' '))
                    .count()
            }
        }

        #[test]
        fn normalize_crlf_bytes_converts_bare_lf_without_doubling_crlf() {
            let mut last_cr = false;
            assert_eq!(
                normalize_crlf_bytes(b"a\nb\r\nc\n".to_vec(), &mut last_cr),
                b"a\r\nb\r\nc\r\n"
            );
            assert!(!last_cr);
            // Split CR and LF across chunks must not double CR.
            assert_eq!(normalize_crlf_bytes(b"x\r".to_vec(), &mut last_cr), b"x\r");
            assert!(last_cr);
            assert_eq!(normalize_crlf_bytes(b"\ny".to_vec(), &mut last_cr), b"\ny");
            assert!(!last_cr);
        }

        #[tokio::test]
        async fn no_isolated_lf_in_any_session_output() {
            let (mut s, c) = session();
            c.g().distinct_running = true;
            c.g().dry_run_plan_text = Some("line one\nline two\r\nline three".to_owned());

            let opening = s.opening_bytes();
            assert_no_bare_lf(&opening, "opening");

            for (label, input) in [
                ("configure", &b"configure\r"[..]),
                ("set-leaf", &b"ex top name R2\r"[..]),
                ("show-config", &b"show configuration\r"[..]),
                (
                    "commit-changes",
                    &b"show configuration commit changes\r"[..],
                ),
                (
                    "display-curly",
                    &b"show full-configuration | display curly-braces\r"[..],
                ),
                (
                    "display-xml",
                    &b"show full-configuration | display xml\r"[..],
                ),
                (
                    "display-json",
                    &b"show full-configuration | display json\r"[..],
                ),
                ("dry-run", &b"commit dry-run\r"[..]),
                ("help", &b"show ?"[..]),
                ("ctrl-u", &[0x15][..]),
                ("tab-choices", &b"show c\t"[..]),
                ("ctrl-u-2", &[0x15][..]),
                ("packages", &b"do show packages\r"[..]),
                ("package-detail", &b"do show packages package alpha\r"[..]),
                ("devices-list", &b"do show devices list\r"[..]),
                ("commit-list", &b"show commit list\r"[..]),
                ("rollback-err", &b"rollback configuration 9\r"[..]),
                ("load-start", &b"load merge terminal\r"[..]),
                ("load-body", &b"ex {\ntop {\nname loaded\n}\n}\n"[..]),
                ("load-eof", &[0x04][..]),
            ] {
                let out = s.receive_bytes(input).await;
                assert_no_bare_lf(&out.bytes, label);
            }

            // Multi-line error from Core must also have no bare LF.
            c.g().read_failure = true;
            c.g().multiline_error = true;
            let err_out = s.receive_bytes(b"show full-configuration\r").await;
            assert_no_bare_lf(&err_out.bytes, "multiline-error");
            let err_text = String::from_utf8_lossy(&err_out.bytes);
            assert!(
                err_text.contains("first error line\r\nsecond error line"),
                "multiline error normalized: {err_text:?}"
            );
        }

        #[tokio::test]
        async fn multi_key_lists_render_all_keys_in_yang_order_and_round_trip() {
            let (mut s, c) = session_with_size(120, 0);
            c.g().distinct_running = true;
            // Start with empty running and empty candidate.
            c.g().running = Some(DataTree::new(schema()));
            c.g().candidate = Some(DataTree::new(schema()));
            let _ = s.opening_bytes();

            send(&mut s, b"configure\r").await;
            let long_desc = "L".repeat(250);
            let long_spaced_desc = format!("uplink to core {}", "Z".repeat(250));
            send(&mut s, b"ex top interface xe 1/1/c1/1 mtu 9000\r").await;
            send(
                &mut s,
                format!("ex top interface xe 1/1/c1/1 description {long_desc}\r").as_bytes(),
            )
            .await;
            send(&mut s, b"ex top interface ge 1/1/c1/1 mtu 9000\r").await;
            send(
                &mut s,
                format!("ex top interface ge 1/1/c1/1 description \"{long_spaced_desc}\"\r")
                    .as_bytes(),
            )
            .await;
            send(&mut s, b"ex top route ipv4 10.0.0.0/24 100 metric 42\r").await;
            send(&mut s, b"ex top route ipv6 2001:db8::/32 200 metric 10\r").await;

            // 1. Style-C rendering (`show full-configuration`)
            let full_raw = s.receive_bytes(b"show full-configuration\r").await.bytes;
            assert_no_bare_lf(&full_raw, "show full-configuration");
            let full = String::from_utf8_lossy(&full_raw);
            assert!(
                full.contains("  interface xe 1/1/c1/1\r\n"),
                "2-key list must show both keys in YANG order: {full:?}"
            );
            assert!(
                full.contains("  interface ge 1/1/c1/1\r\n"),
                "second 2-key entry missing: {full:?}"
            );
            assert!(
                full.contains("  route ipv4 10.0.0.0/24 100\r\n"),
                "3-key list must show all 3 keys in YANG order: {full:?}"
            );
            assert!(
                full.contains(&format!("   description {long_desc}\r\n")),
                "long value must not be truncated: {full:?}"
            );

            // 2. `display curly-braces`
            let curly_raw = s
                .receive_bytes(b"show full-configuration | display curly-braces\r")
                .await
                .bytes;
            assert_no_bare_lf(&curly_raw, "display curly-braces");
            let curly = String::from_utf8_lossy(&curly_raw);
            assert!(curly.contains("interface xe 1/1/c1/1 {\r\n"), "{curly:?}");
            assert!(
                curly.contains("route ipv4 10.0.0.0/24 100 {\r\n"),
                "{curly:?}"
            );

            // 3. `show configuration commit changes` (indentation, `!`, ancestor-aware diff, long value)
            // First put `interface xe 1/1/c1/1` into running so only `ge` + `route` are new;
            // `ge` has the SAME `mtu 9000` line as `xe`, which must NOT be dropped!
            let mut partial_running = DataTree::new(schema());
            partial_running
                .define_text(
                    &nos_data::path::DataPath::parse(
                        "/ex-cli:ex/top/interface[type='xe'][interface-id='1/1/c1/1']/mtu",
                    )
                    .unwrap(),
                    "9000",
                )
                .unwrap();
            partial_running
                .define_text(
                    &nos_data::path::DataPath::parse(
                        "/ex-cli:ex/top/interface[type='xe'][interface-id='1/1/c1/1']/description",
                    )
                    .unwrap(),
                    &long_desc,
                )
                .unwrap();
            c.g().running = Some(partial_running);

            let changes_raw = s
                .receive_bytes(b"show configuration commit changes\r")
                .await
                .bytes;
            assert_no_bare_lf(&changes_raw, "show configuration commit changes");
            let changes = String::from_utf8_lossy(&changes_raw);
            assert!(
                changes.contains(&format!(
                    "ex\r\n top\r\n  interface ge 1/1/c1/1\r\n   mtu 9000\r\n   description {long_spaced_desc}\r\n  !\r\n"
                )),
                "new 2-key entry with identical child leaf and long value must appear intact with 1-space indent and !: {changes:?}"
            );
            assert!(
                changes.contains("  route ipv4 10.0.0.0/24 100\r\n   metric 42\r\n  !\r\n"),
                "new 3-key entry must appear with 1-space indent and !: {changes:?}"
            );
            assert!(
                !changes.contains("interface xe 1/1/c1/1"),
                "unchanged 2-key entry must be omitted from commit changes: {changes:?}"
            );

            // 4. Error paths on 2-key and 3-key lists (server and device-prefixed)
            let bad_key = send(
                &mut s,
                b"ex { top { route ipv4 10.0.0.0/24 not-a-u16 { metric 1 } } }\r",
            )
            .await;
            assert!(
                bad_key.contains("invalid value 'not-a-u16' for nh-id (uint16)")
                    && bad_key.contains("route ipv4 10.0.0.0/24 \"not-a-u16\""),
                "3-key error must identify the 3rd key and show all keys: {bad_key:?}"
            );
            let bad_dev_key = send(
                &mut s,
                b"devices device sros1 config { ex { top { route ipv4 10.0.0.0/24 bad-nh { metric 1 } } } }\r",
            )
            .await;
            assert!(
                bad_dev_key.contains("invalid value 'bad-nh' for nh-id (uint16)")
                    && bad_dev_key.contains(
                        "devices device sros1 config ex top route ipv4 10.0.0.0/24 \"bad-nh\""
                    ),
                "device-prefixed 3-key error must identify the 3rd key and show all keys: {bad_dev_key:?}"
            );
            let bad_child = send(
                &mut s,
                b"ex { top { interface xe 1/1/c1/1 { unknown-leaf 1 } } }\r",
            )
            .await;
            assert!(
                bad_child.contains("under ex top interface xe 1/1/c1/1"),
                "unknown element error must preserve all list keys: {bad_child:?}"
            );

            // 5. Round-trip: paste rendered style-C AND rendered curly-braces into fresh sessions
            let expected_tree = c.g().candidate.clone().expect("candidate");
            let style_c_rendered = rendered_cli(&expected_tree, None);
            let curly_rendered = rendered_curly(&expected_tree);

            for (label, payload) in [("style-C", style_c_rendered), ("curly", curly_rendered)] {
                let (mut s2, c2) = session_with_size(120, 0);
                c2.g().running = Some(DataTree::new(schema()));
                c2.g().candidate = Some(DataTree::new(schema()));
                let _ = s2.opening_bytes();
                send(&mut s2, b"configure\r").await;
                let pasted = format!("\x1b[200~{payload}\x1b[201~");
                let out = send(&mut s2, pasted.as_bytes()).await;
                assert!(
                    !out.contains("Error:"),
                    "{label} round-trip failed: {out:?}"
                );
                let obtained = c2.g().candidate.clone().expect("round-trip candidate");
                let difference = nos_data::diff::diff(&expected_tree, &obtained).expect("diff");
                assert!(
                    difference.is_empty(),
                    "{label} round-trip produced differences: {:?}",
                    difference.changes().len()
                );
            }
        }

        #[tokio::test]
        async fn session_tab_and_help_complete_commands_step_by_step() {
            let (mut s, c) = session();
            c.g().devices = vec![DeviceId::new("sros1").expect("id")];
            let _ = s.opening_bytes();

            // Operational: `show configuration commit changes` step by step
            let out = send(&mut s, b"show conf\t").await;
            assert!(out.contains("show configuration "), "tab conf: {out:?}");
            let help = send(&mut s, b"?").await;
            for expected in ["commit", "devices", "ex", "running"] {
                assert!(
                    help.contains(expected),
                    "show configuration ? missing {expected}: {help:?}"
                );
            }
            let out = send(&mut s, b"c\t").await;
            assert!(
                out.contains("show configuration commit "),
                "tab commit: {out:?}"
            );
            let help = send(&mut s, b"?").await;
            assert!(
                help.contains("changes") && help.contains("list"),
                "show configuration commit ? missing changes/list: {help:?}"
            );
            let out = send(&mut s, b"ch\t").await;
            assert!(
                out.contains("show configuration commit changes "),
                "tab changes: {out:?}"
            );
            let out = send(&mut s, b"| d\t").await;
            assert!(out.contains("| d"), "ambiguous pipe d: {out:?}");
            let out = send(&mut s, b"is\t").await;
            assert!(out.contains("| display "), "tab display: {out:?}");
            let out = send(&mut s, b"cu\t").await;
            assert!(
                out.contains("| display curly-braces "),
                "tab curly: {out:?}"
            );

            // Operational: `show packages` + pipe completion + no duplicate after package name + `logout session`
            send(&mut s, &[0x15]).await;
            let out = send(&mut s, b"show pa\tp\tal\t").await;
            assert!(
                out.contains("show packages package alpha "),
                "show packages chain: {out:?}"
            );
            let after_pkg = send(&mut s, b"?").await;
            assert!(
                !after_pkg.contains("\r\nalpha"),
                "after full package name, must not re-propose alpha: {after_pkg:?}"
            );
            let pkg_pipe = send(&mut s, b"| inc\t").await;
            assert!(
                pkg_pipe.contains("| include "),
                "pipe completion after show packages: {pkg_pipe:?}"
            );
            send(&mut s, &[0x15]).await;
            let dev_pipe = send(&mut s, b"show devices list | exc\t").await;
            assert!(
                dev_pipe.contains("| exclude "),
                "pipe completion after show devices list: {dev_pipe:?}"
            );
            send(&mut s, &[0x15]).await;
            let dev_cfg_pipe = send(
                &mut s,
                b"show configuration devices device sros1 config | dis\tcu\t",
            )
            .await;
            assert!(
                dev_cfg_pipe.contains("| display curly-braces "),
                "pipe completion after show configuration devices device: {dev_cfg_pipe:?}"
            );
            send(&mut s, &[0x15]).await;
            let out = send(&mut s, b"log\ts\t").await;
            assert!(out.contains("logout session "), "logout session: {out:?}");

            // Configuration: `load merge|replace terminal`, `commit ...`, `rollback configuration`, `do ...`
            send(&mut s, &[0x15]).await;
            send(&mut s, b"configure\r").await;
            let help = send(&mut s, b"load ?").await;
            assert!(
                help.contains("merge") && help.contains("replace"),
                "load ?: {help:?}"
            );
            let out = send(&mut s, b"m\tt\t").await;
            assert!(
                out.contains("load merge terminal "),
                "load merge terminal: {out:?}"
            );
            send(&mut s, &[0x15]).await;
            let out = send(&mut s, b"load r\tt\t").await;
            assert!(
                out.contains("load replace terminal "),
                "load replace terminal: {out:?}"
            );
            send(&mut s, &[0x15]).await;
            let out = send(&mut s, b"commit dr\tla\t").await;
            assert!(
                out.contains("commit dry-run label "),
                "commit multi-option: {out:?}"
            );
            send(&mut s, &[0x15]).await;
            let out = send(&mut s, b"rollback c\t").await;
            assert!(
                out.contains("rollback configuration "),
                "rollback configuration: {out:?}"
            );
            send(&mut s, &[0x15]).await;
            let out = send(&mut s, b"do show configuration c\tch\t").await;
            assert!(
                out.contains("do show configuration commit changes "),
                "do show configuration commit changes: {out:?}"
            );

            // Device submode completion uses device schema
            send(&mut s, &[0x15]).await;
            send(&mut s, b"devices device sros1 config\r").await;
            let out = send(&mut s, b"ex to\t").await;
            assert!(
                out.contains("ex top "),
                "device submode completion: {out:?}"
            );
        }

        #[tokio::test]
        async fn history_navigation_replaces_line_in_place_for_short_and_wrapped_lines() {
            // Narrow 25-column terminal so long commands wrap across multiple screen rows.
            let width = 25u16;
            let (mut s, _) = session_with_size(width, 24);
            let mut screen = ScreenSim::new(usize::from(width));
            screen.feed(&s.opening_bytes());

            // Enter configuration mode and run two commands: one long (wraps), one short.
            let r = s.receive_bytes(b"configure\r").await.bytes;
            assert_no_bare_lf(&r, "configure");
            let long_cmd = "commit dry-run devices device sros1";
            let _ = s.receive_bytes(format!("{long_cmd}\r").as_bytes()).await;
            let _ = s.receive_bytes(b"commit\r").await;

            // Reset virtual screen to fresh `nos(config)# ` prompt line to inspect navigation bytes.
            screen = ScreenSim::new(usize::from(width));
            screen.feed(s.prompt().as_bytes());

            // 1. Up arrow -> recalls short `commit`
            let up1 = s.receive_bytes(b"\x1b[A").await.bytes;
            assert!(!up1.contains(&b'\n'), "history must not emit LF: {up1:?}");
            assert!(
                up1.contains(&b'\r'),
                "history must CR to line start: {up1:?}"
            );
            assert!(
                up1.windows(3).any(|w| w == b"\x1b[J"),
                "history must clear tail: {up1:?}"
            );
            screen.feed(&up1);
            assert_eq!(screen.non_empty_text(), "nos(config)# commit");

            // 2. Up arrow again -> recalls long wrapped command (49 chars = 2 wrapped rows + partial)
            let up2 = s.receive_bytes(b"\x1b[A").await.bytes;
            assert!(
                !up2.contains(&b'\n'),
                "wrapped history must not emit LF: {up2:?}"
            );
            screen.feed(&up2);
            assert_eq!(screen.non_empty_text(), format!("nos(config)# {long_cmd}"));
            assert!(
                screen.non_empty_row_count() >= 2,
                "long command must wrap across multiple rows"
            );

            // 3. Move left into the wrapped line, then press Down -> recalls shorter `commit`,
            //    clearing all wrapped rows cleanly in place.
            let lefts = s.receive_bytes(b"\x1b[D\x1b[D\x1b[D\x1b[D").await.bytes;
            assert!(!lefts.contains(&b'\n'));
            screen.feed(&lefts);

            let down1 = s.receive_bytes(b"\x1b[B").await.bytes;
            assert!(!down1.contains(&b'\n'), "down must not emit LF: {down1:?}");
            assert!(
                down1
                    .windows(2)
                    .any(|w| w == b"\x1b[" && down1.contains(&b'A')),
                "down from wrapped row must move cursor up: {down1:?}"
            );
            screen.feed(&down1);
            assert_eq!(screen.non_empty_text(), "nos(config)# commit");
            assert_eq!(
                screen.non_empty_row_count(),
                1,
                "shorter recalled line must clear old wrapped rows"
            );

            // 4. Down arrow again -> returns to empty line (`nos(config)# `)
            let down2 = s.receive_bytes(b"\x1b[B").await.bytes;
            assert!(!down2.contains(&b'\n'));
            screen.feed(&down2);
            assert_eq!(screen.non_empty_text(), "nos(config)#");

            // 5. Ctrl-P / Ctrl-N behave identically
            let cp1 = s.receive_bytes(&[0x10]).await.bytes;
            assert!(!cp1.contains(&b'\n'));
            screen.feed(&cp1);
            assert_eq!(screen.non_empty_text(), "nos(config)# commit");

            let cp2 = s.receive_bytes(&[0x10]).await.bytes;
            assert!(!cp2.contains(&b'\n'));
            screen.feed(&cp2);
            assert_eq!(screen.non_empty_text(), format!("nos(config)# {long_cmd}"));

            let cn1 = s.receive_bytes(&[0x0e]).await.bytes;
            assert!(!cn1.contains(&b'\n'));
            screen.feed(&cn1);
            assert_eq!(screen.non_empty_text(), "nos(config)# commit");

            let cn2 = s.receive_bytes(&[0x0e]).await.bytes;
            assert!(!cn2.contains(&b'\n'));
            screen.feed(&cn2);
            assert_eq!(screen.non_empty_text(), "nos(config)#");
        }

        #[tokio::test]
        async fn line_editing_shortcuts_and_wrapped_in_place_redraw() {
            // 25-column terminal: prompt `nos# ` (5 chars) + long line wraps over 3 screen rows.
            let width = 25u16;
            let (mut s, _) = session_with_size(width, 24);
            let mut screen = ScreenSim::new(usize::from(width));
            let opening = s.opening_bytes();
            assert_no_bare_lf(&opening, "opening");
            // Place fresh prompt at row 0 of screen sim
            screen.feed(b"nos# ");

            // Type a long wrapped line (58 chars + 5 prompt = 63 chars -> 3 rows on 25-col screen).
            let initial = b"show configuration devices device sros1 config interfaces";
            let typed = s.receive_bytes(initial).await.bytes;
            assert!(!typed.contains(&b'\n'), "typing must not emit LF");
            screen.feed(&typed);
            assert_eq!(
                screen.non_empty_text(),
                "nos# show configuration devices device sros1 config interfaces"
            );
            assert_eq!(screen.non_empty_row_count(), 3);

            // Ctrl+Backspace (0x08 from Windows Terminal + OpenSSH): deletes `interfaces` IN PLACE!
            let b08 = s.receive_bytes(&[0x08]).await.bytes;
            assert!(!b08.contains(&b'\n'), "0x08 must not emit LF: {b08:?}");
            assert!(
                b08.windows(4).any(|w| w == b"\x1b[2A"),
                "0x08 on row 2 must move up 2 rows: {b08:?}"
            );
            screen.feed(&b08);
            assert_eq!(
                screen.non_empty_text(),
                "nos# show configuration devices device sros1 config"
            );

            // Ctrl-W (0x17): deletes `config` IN PLACE!
            let b17 = s.receive_bytes(&[0x17]).await.bytes;
            assert!(!b17.contains(&b'\n'));
            screen.feed(&b17);
            assert_eq!(
                screen.non_empty_text(),
                "nos# show configuration devices device sros1"
            );

            // Alt+Backspace (ESC 0x7f): deletes `sros1` IN PLACE!
            let esc_del = s.receive_bytes(b"\x1b\x7f").await.bytes;
            assert!(!esc_del.contains(&b'\n'));
            screen.feed(&esc_del);
            assert_eq!(
                screen.non_empty_text(),
                "nos# show configuration devices device"
            );

            // CSI u Ctrl+Backspace (ESC[127;5u): deletes `device` IN PLACE!
            let csi_u = s.receive_bytes(b"\x1b[127;5u").await.bytes;
            assert!(!csi_u.contains(&b'\n'));
            screen.feed(&csi_u);
            assert_eq!(screen.non_empty_text(), "nos# show configuration devices");

            // Backspace (0x7f): first deletes the trailing space, second deletes `s` IN PLACE!
            let del_space = s.receive_bytes(&[0x7f]).await.bytes;
            assert!(!del_space.contains(&b'\n'));
            screen.feed(&del_space);
            assert_eq!(s.line, "show configuration devices");
            let del1 = s.receive_bytes(&[0x7f]).await.bytes;
            assert!(!del1.contains(&b'\n'));
            screen.feed(&del1);
            assert_eq!(screen.non_empty_text(), "nos# show configuration device");
            assert_eq!(s.line, "show configuration device");

            // Alt-B (ESC b) moves to start of `device`; Delete (ESC[3~) deletes `d` under cursor!
            let alt_b = s.receive_bytes(b"\x1bb").await.bytes;
            assert!(!alt_b.contains(&b'\n'));
            screen.feed(&alt_b);
            let suppr = s.receive_bytes(b"\x1b[3~").await.bytes;
            assert!(!suppr.contains(&b'\n'));
            screen.feed(&suppr);
            assert_eq!(s.line, "show configuration evice");
            assert_eq!(screen.non_empty_text(), "nos# show configuration evice");

            // Alt-F (ESC f) moves to end of `evice`; Ctrl-A moves to start; Ctrl-E moves to end.
            let alt_f = s.receive_bytes(b"\x1bf").await.bytes;
            assert!(!alt_f.contains(&b'\n'));
            screen.feed(&alt_f);
            assert_eq!(s.cursor, s.line.len());

            let home = s.receive_bytes(&[0x01]).await.bytes;
            assert!(!home.contains(&b'\n'));
            screen.feed(&home);
            assert_eq!(s.cursor, 0);
            assert_eq!((screen.row, screen.col), (0, 5));

            let end = s.receive_bytes(&[0x05]).await.bytes;
            assert!(!end.contains(&b'\n'));
            screen.feed(&end);
            assert_eq!(s.cursor, s.line.len());

            // Ctrl-B / Ctrl-F / Home (ESC[H) / End (ESC[F)
            let home_csi = s.receive_bytes(b"\x1b[H").await.bytes;
            screen.feed(&home_csi);
            assert_eq!(s.cursor, 0);
            // Move forward one word (`show`) via Alt-F, then Ctrl-U deletes `show` keeping the rest!
            let af = s.receive_bytes(b"\x1bf").await.bytes;
            screen.feed(&af);
            let cu = s.receive_bytes(&[0x15]).await.bytes;
            assert!(!cu.contains(&b'\n'));
            screen.feed(&cu);
            assert_eq!(s.line, " configuration evice");
            assert_eq!(s.cursor, 0);
            assert_eq!(screen.non_empty_text(), "nos#  configuration evice");

            // Move right past ` configuration`, then Ctrl-K deletes ` evice` (cursor -> end)!
            let af2 = s.receive_bytes(b"\x1bf").await.bytes;
            screen.feed(&af2);
            let ck = s.receive_bytes(&[0x0b]).await.bytes;
            assert!(!ck.contains(&b'\n'));
            screen.feed(&ck);
            assert_eq!(s.line, " configuration");
            assert_eq!(screen.non_empty_text(), "nos#  configuration");

            // Ctrl-L clears screen (ESC[2J ESC[H) and redraws prompt + line
            let cl = s.receive_bytes(&[0x0c]).await.bytes;
            assert!(
                cl.starts_with(b"\x1b[2J\x1b[H"),
                "Ctrl-L must clear screen and home cursor: {cl:?}"
            );
            assert!(!cl.contains(&b'\n'));
            screen.feed(&cl);
            assert_eq!(screen.non_empty_text(), "nos#  configuration");

            // Exact terminal width multiple (`xenl`): prompt(5) + 20 chars = 25 == width!
            // Must NOT erase the 20th character!
            let _ = s.receive_bytes(&[0x05, 0x15]).await;
            screen = ScreenSim::new(usize::from(width));
            screen.feed(b"nos# ");
            let exact = s.receive_bytes(b"12345678901234567890").await.bytes;
            assert!(!exact.contains(&b'\n'));
            screen.feed(&exact);
            assert_eq!(screen.non_empty_text(), "nos# 12345678901234567890");

            // Window resize (`window-change`) from 25 -> 15 cols, then edit in place
            s.resize(&TerminalParameters {
                type_terminal: "xterm-256color".to_owned(),
                columns: 15,
                lines: 24,
            });
            let resized_bs = s.receive_bytes(&[0x7f]).await.bytes;
            assert!(!resized_bs.contains(&b'\n'));
            assert!(
                resized_bs.windows(4).any(|w| w == b"\x1b[1A"),
                "after resize to 15 cols, 25-char line is on row 1 so redraw moves up 1: {resized_bs:?}"
            );
            assert_eq!(s.line, "1234567890123456789");

            // Enter from row 0 of a wrapped line moves cursor down before CRLF so output
            // does not overwrite wrapped rows.
            let _ = s.receive_bytes(&[0x01]).await;
            let enter = s.receive_bytes(b"\r").await.bytes;
            assert!(
                enter.starts_with(b"\x1b[1B\r\n"),
                "Enter from row 0 of 2-row wrapped line must move down 1 row first: {enter:?}"
            );
            assert_no_bare_lf(&enter, "enter-from-wrapped-row-0");
        }

        #[tokio::test]
        async fn short_line_editing_shortcuts_stay_in_place() {
            let width = 80u16;
            let (mut s, _) = session_with_size(width, 24);
            let mut screen = ScreenSim::new(usize::from(width));
            let _ = s.opening_bytes();
            screen.feed(b"nos# ");

            let typed = s.receive_bytes(b"one two three four five six").await.bytes;
            assert!(!typed.contains(&b'\n'));
            screen.feed(&typed);
            assert_eq!(screen.non_empty_row_count(), 1);
            assert_eq!(screen.non_empty_text(), "nos# one two three four five six");

            // Word deletions on short line: 0x08, 0x17, ESC 0x7f, ESC[8;5u
            for (seq, expected) in [
                (&[0x08][..], "one two three four five "),
                (&[0x17][..], "one two three four "),
                (&b"\x1b\x7f"[..], "one two three "),
                (&b"\x1b[8;5u"[..], "one two "),
            ] {
                let bytes = s.receive_bytes(seq).await.bytes;
                assert!(!bytes.contains(&b'\n'), "no LF on {seq:?}: {bytes:?}");
                screen.feed(&bytes);
                assert_eq!(s.line, expected);
                assert_eq!(screen.non_empty_row_count(), 1);
                assert_eq!(
                    screen.non_empty_text(),
                    format!("nos# {}", expected.trim_end())
                );
            }

            // Backspace (0x7f), Alt-B, Delete (ESC[3~), Alt-F, Home, End, Ctrl-U, Ctrl-K, Ctrl-L
            let bs = s.receive_bytes(&[0x7f]).await.bytes;
            screen.feed(&bs);
            assert_eq!(s.line, "one two");

            let ab = s.receive_bytes(b"\x1bb").await.bytes;
            screen.feed(&ab);
            let del = s.receive_bytes(b"\x1b[3~").await.bytes;
            screen.feed(&del);
            assert_eq!(s.line, "one wo");

            let af = s.receive_bytes(b"\x1bf").await.bytes;
            screen.feed(&af);
            assert_eq!(s.cursor, s.line.len());

            let home = s.receive_bytes(&[0x01]).await.bytes;
            screen.feed(&home);
            assert_eq!(s.cursor, 0);
            let end = s.receive_bytes(&[0x05]).await.bytes;
            screen.feed(&end);
            assert_eq!(s.cursor, s.line.len());

            // Left x2 -> Ctrl-K cuts "wo", then Ctrl-U cuts "one "
            let lefts = s.receive_bytes(b"\x1b[D\x1b[D").await.bytes;
            screen.feed(&lefts);
            let ck = s.receive_bytes(&[0x0b]).await.bytes;
            assert!(!ck.contains(&b'\n'));
            screen.feed(&ck);
            assert_eq!(s.line, "one ");

            let cu = s.receive_bytes(&[0x15]).await.bytes;
            assert!(!cu.contains(&b'\n'));
            screen.feed(&cu);
            assert_eq!(s.line, "");
            assert_eq!(screen.non_empty_text(), "nos#");

            let retype = s.receive_bytes(b"show cli").await.bytes;
            screen.feed(&retype);
            let cl = s.receive_bytes(&[0x0c]).await.bytes;
            assert!(cl.starts_with(b"\x1b[2J\x1b[H"));
            assert!(!cl.contains(&b'\n'));
            screen.feed(&cl);
            assert_eq!(screen.non_empty_row_count(), 1);
            assert_eq!(screen.non_empty_text(), "nos# show cli");
        }

        #[test]
        fn render_and_diff_large_multi_key_tree_is_linear() {
            let mut running = DataTree::new(schema());
            let mut candidate = DataTree::new(schema());
            for i in 0..2_500u32 {
                let p = format!("/ex-cli:ex/top/interface[type='xe'][interface-id='1/1/c{i}']/mtu");
                let dp = nos_data::path::DataPath::parse(&p).unwrap();
                running.define_text(&dp, "1500").unwrap();
                candidate.define_text(&dp, "1500").unwrap();
            }
            for i in 2_500..5_000u32 {
                let p = format!("/ex-cli:ex/top/interface[type='ge'][interface-id='1/1/c{i}']/mtu");
                let dp = nos_data::path::DataPath::parse(&p).unwrap();
                candidate.define_text(&dp, "1500").unwrap();
            }
            for run in 1..=2 {
                let start = std::time::Instant::now();
                let r_text = rendered_cli(&running, None);
                let c_text = rendered_cli(&candidate, None);
                let diff_text = rendered_cli_changes(&c_text, &r_text);
                let mut last_cr = false;
                let normalized = normalize_crlf_bytes(diff_text.into_bytes(), &mut last_cr);
                let elapsed = start.elapsed();
                assert_no_bare_lf(&normalized, "large-diff");
                assert!(
                    String::from_utf8_lossy(&normalized).contains("interface ge 1/1/c4999"),
                    "last new entry present"
                );
                assert!(
                    !String::from_utf8_lossy(&normalized).contains("interface xe 1/1/c0"),
                    "unchanged entry excluded"
                );
                eprintln!(
                    "large_multi_key_5000_run_{run}: {:.3} ms ({} bytes)",
                    elapsed.as_secs_f64() * 1_000.0,
                    normalized.len()
                );
                assert!(elapsed < std::time::Duration::from_secs(5));
            }
        }
    }

    mod lot4_fixes {
        use super::*;
        use crate::errors::{ErrorLabel, ErrorType, NorthError};
        use crate::tls::{
            AccessAction, Authenticator, Core, DeviceResult, FutureCore, Identity, Listener,
            ListenerLimits, Method, NorthConfirmationState, NorthPlan, NorthboundCommitResult,
            NorthboundTarget, ServiceRequest,
        };
        use nos_data::codec_json::OperationTree;
        use nos_data::defaults::DefaultMode;
        use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
        use nos_data::path::DataPath;
        use nos_data::tree::{DataTree, IdDatastore};
        use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
        use nos_store::history_log::CommitSummary;
        use nos_txn::errors::EffectOnDevice;
        use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint};
        use nos_txn::tracked::{IdTransaction, commit_message, start_message};
        use nos_txn::transaction::device_failure_message;
        use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
        use std::collections::BTreeMap;
        use std::net::IpAddr;
        use std::sync::{Mutex, OnceLock};

        const SERVER_YANG_A: &str = r#"
module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  container services {
    list l3vpn {
      key "name";
      leaf name { type string; }
      leaf asn { type uint32; }
    }
  }
  container kickers {
    leaf enabled { type boolean; }
  }
}
"#;

        const SERVER_YANG_B: &str = r#"
module nos-kicker-ext {
  yang-version 1.1;
  namespace "urn:nos:kicker-ext";
  prefix nke;
  container kickers {
    leaf interval { type uint16; }
  }
}
"#;

        const DEV_YANG: &str = r#"
module dev-cfg {
  yang-version 1.1;
  namespace "urn:nos:dev-cfg";
  prefix dc;
  container system {
    leaf hostname { type string; }
    leaf domain { type string; }
  }
  container interfaces {
    list interface {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; }
    }
  }
}
"#;

        fn server_schema() -> Arc<YangContext> {
            static S: OnceLock<Arc<YangContext>> = OnceLock::new();
            S.get_or_init(|| {
                Arc::new(
                    ContextBuilder::new()
                        .add_module_text(SERVER_YANG_A, FormatSource::Yang)
                        .and_then(|b| b.add_module_text(SERVER_YANG_B, FormatSource::Yang))
                        .and_then(ContextBuilder::compile)
                        .expect("valid server schema"),
                )
            })
            .clone()
        }

        fn dev_schema() -> Arc<YangContext> {
            static S: OnceLock<Arc<YangContext>> = OnceLock::new();
            S.get_or_init(|| {
                Arc::new(
                    ContextBuilder::new()
                        .add_module_text(DEV_YANG, FormatSource::Yang)
                        .and_then(ContextBuilder::compile)
                        .expect("valid device schema"),
                )
            })
            .clone()
        }

        struct DummyAuth;
        impl Authenticator for DummyAuth {
            fn verify_password(
                &self,
                _: &str,
                _: &str,
                _: IpAddr,
                _: Listener,
            ) -> Result<Identity, NorthError> {
                Err(NorthError::Usage {
                    message: "unused".into(),
                })
            }
            fn verify_public_key(
                &self,
                _: &str,
                _: &str,
                _: IpAddr,
                _: Listener,
            ) -> Result<Identity, NorthError> {
                Err(NorthError::Usage {
                    message: "unused".into(),
                })
            }
            fn identity_from_certificate(
                &self,
                _: &[u8],
                _: IpAddr,
                _: Listener,
            ) -> Result<Identity, NorthError> {
                Err(NorthError::Usage {
                    message: "unused".into(),
                })
            }
        }

        #[derive(Default)]
        struct Lot4State {
            server_running: Option<DataTree>,
            server_candidate: Option<DataTree>,
            dev_running: BTreeMap<DeviceId, DataTree>,
            dev_candidate: BTreeMap<DeviceId, DataTree>,
            denied_devices: Vec<DeviceId>,
            service_requests: Vec<ServiceRequest>,
            plan_empty: bool,
            empty_txn_error: bool,
            confirmation: Option<NorthConfirmationState>,
            confirmed_calls: usize,
            history: Vec<CommitSummary>,
            rolled_back_to: Option<CommitNumber>,
        }

        struct Lot4Core {
            host_name: Option<String>,
            state: Mutex<Lot4State>,
        }

        impl Lot4Core {
            fn new(host_name: Option<&str>) -> Arc<Self> {
                Arc::new(Self {
                    host_name: host_name.map(str::to_owned),
                    state: Mutex::new(Lot4State {
                        server_running: Some(DataTree::new(server_schema())),
                        server_candidate: Some(DataTree::new(server_schema())),
                        ..Lot4State::default()
                    }),
                })
            }

            fn g(&self) -> std::sync::MutexGuard<'_, Lot4State> {
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            }

            fn access_denied() -> NorthError {
                NorthError::Protocol {
                    error_type: ErrorType::Application,
                    label: ErrorLabel::AccessDenied,
                    path: None,
                    message: "access denied".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                }
            }
        }

        impl Core for Lot4Core {
            fn cli_host_name(&self) -> Option<&str> {
                self.host_name.as_deref()
            }

            fn schema_server(&self) -> Arc<YangContext> {
                server_schema()
            }

            fn schema_device(&self, _: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
                Box::pin(std::future::ready(Ok(dev_schema())))
            }

            fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
                let mut ids: Vec<DeviceId> = {
                    let e = self.g();
                    e.dev_running
                        .keys()
                        .chain(e.dev_candidate.keys())
                        .cloned()
                        .collect()
                };
                ids.sort();
                ids.dedup();
                Box::pin(std::future::ready(Ok(ids)))
            }

            fn read_config(
                &self,
                identity: &Identity,
                datastore: Datastore,
                target: &NorthboundTarget,
                _: ReadVersion,
            ) -> FutureCore<'_, Option<DataTree>> {
                if self
                    .authorize(identity, AccessAction::Read, target)
                    .is_err()
                {
                    return Box::pin(std::future::ready(Err(Self::access_denied())));
                }
                let e = self.g();
                let tree = match target {
                    NorthboundTarget::Server(_) => match datastore {
                        Datastore::Running => e.server_running.clone(),
                        Datastore::Candidate => e.server_candidate.clone(),
                    },
                    NorthboundTarget::Device { id, .. } => {
                        if e.denied_devices.contains(id) {
                            return Box::pin(std::future::ready(Err(Self::access_denied())));
                        }
                        match datastore {
                            Datastore::Running => e.dev_running.get(id).cloned(),
                            Datastore::Candidate => e.dev_candidate.get(id).cloned(),
                        }
                    }
                };
                Box::pin(std::future::ready(Ok(tree)))
            }

            fn read_state(
                &self,
                _: &Identity,
                _: &NorthboundTarget,
            ) -> FutureCore<'_, Option<DataTree>> {
                Box::pin(std::future::ready(Ok(None)))
            }

            fn prepare_plan(
                &self,
                _: &Identity,
                _: Vec<NorthboundModification>,
            ) -> FutureCore<'_, NorthPlan> {
                Box::pin(std::future::ready(Err(NorthError::Usage {
                    message: "unused".into(),
                })))
            }

            fn prepare_candidate_plan(&self, _: &Identity) -> FutureCore<'_, NorthPlan> {
                let e = self.g();
                if e.empty_txn_error {
                    return Box::pin(std::future::ready(Err(NorthError::Transaction(Box::new(
                        nos_txn::errors::TxnError::EmptyTransaction,
                    )))));
                }
                let desired = e
                    .server_candidate
                    .clone()
                    .unwrap_or_else(|| DataTree::new(server_schema()));
                let difference = nos_data::diff::diff(&desired, &desired).expect("diff");
                let dev = DeviceId::new("r1").expect("id");
                let plan = Plan {
                    id: IdTransaction::from_value(1),
                    device: dev.clone(),
                    version_base: CommitNumber(1),
                    target: IdDatastore::Running,
                    revision_sent: difference.in_revision(Deletion::Delete),
                    difference,
                    desired,
                    load: Vec::new(),
                    steps: Vec::new(),
                    fingerprint: PlanFingerprint::from_bytes([0; 32]),
                    default_operation: DefaultOperation::Merge,
                    fingerprint_schema: server_schema().fingerprint(),
                    defaults_mode: DefaultMode::Explicit,
                };
                Box::pin(std::future::ready(Ok(NorthPlan {
                    fingerprint: plan.fingerprint,
                    devices: vec![dev],
                    empty: e.plan_empty,
                    plan,
                })))
            }

            fn apply_plan(
                &self,
                _: &Identity,
                plan: &NorthPlan,
                _: &NorthCommitOptions,
            ) -> FutureCore<'_, NorthboundCommitResult> {
                Box::pin(std::future::ready(Ok(NorthboundCommitResult {
                    transaction: plan.plan.id,
                    version: Some(CommitNumber(2)),
                    plan_text: Some("ok".to_owned()),
                    queue_id: None,
                })))
            }

            fn modify_candidate(
                &self,
                _: &Identity,
                modifications: Vec<NorthboundModification>,
            ) -> FutureCore<'_, ()> {
                let mut e = self.g();
                for m in modifications {
                    match m.device {
                        None => {
                            let tree = e
                                .server_candidate
                                .get_or_insert_with(|| DataTree::new(server_schema()));
                            if let ModificationTarget::Edition(ed) = m.target {
                                apply_edition(tree, &ed, DefaultOperation::Merge).expect("merge");
                            }
                        }
                        Some(id) => {
                            let tree = e
                                .dev_candidate
                                .entry(id)
                                .or_insert_with(|| DataTree::new(dev_schema()));
                            if let ModificationTarget::Edition(ed) = m.target {
                                apply_edition(tree, &ed, DefaultOperation::Merge).expect("merge");
                            }
                        }
                    }
                }
                Box::pin(std::future::ready(Ok(())))
            }

            fn validate(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }

            fn cancel_candidate(&self, _: &Identity) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }

            fn set_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }

            fn release_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }

            fn session_terminated(&self, _: u32) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }

            fn holding_lock(
                &self,
                _: Datastore,
            ) -> FutureCore<'_, Option<crate::tls::NorthboundLock>> {
                Box::pin(std::future::ready(Ok(None)))
            }

            fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
                Box::pin(std::future::ready(Ok(self.g().confirmation.clone())))
            }

            fn confirm(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
                let mut e = self.g();
                e.confirmed_calls += 1;
                e.confirmation = None;
                Box::pin(std::future::ready(Ok(())))
            }

            fn cancel_confirmation(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }

            fn execute_operation(
                &self,
                _: &Identity,
                _: Option<&DeviceId>,
                _: OperationTree,
            ) -> FutureCore<'_, Option<OperationTree>> {
                Box::pin(std::future::ready(Ok(None)))
            }

            fn source_module(&self, _: &str, _: Option<&str>) -> FutureCore<'_, String> {
                Box::pin(std::future::ready(Ok(String::new())))
            }

            fn history_log(
                &self,
                _: &Identity,
                limit: usize,
            ) -> FutureCore<'_, Vec<CommitSummary>> {
                let items = self.g().history.iter().take(limit).cloned().collect();
                Box::pin(std::future::ready(Ok(items)))
            }

            fn rollback_candidate(&self, _: &Identity, target: CommitNumber) -> FutureCore<'_, ()> {
                self.g().rolled_back_to = Some(target);
                Box::pin(std::future::ready(Ok(())))
            }

            fn authorize(
                &self,
                identity: &Identity,
                action: AccessAction,
                target: &NorthboundTarget,
            ) -> Result<(), NorthError> {
                match identity.name.as_str() {
                    "noc-n1" if action == AccessAction::Write => Err(Self::access_denied()),
                    // `ing-reseau`: `write-default: deny`, only permitted on `/tailf-ncs:services`.
                    "ing-reseau" if action == AccessAction::Write => match target {
                        NorthboundTarget::Server(p)
                            if p.to_string().starts_with("/tailf-ncs:services") =>
                        {
                            Ok(())
                        }
                        _ => Err(Self::access_denied()),
                    },
                    _ => Ok(()),
                }
            }

            fn authorize_may_write(
                &self,
                identity: &Identity,
                target: &NorthboundTarget,
            ) -> Result<(), NorthError> {
                match identity.name.as_str() {
                    "noc-n1" => Err(Self::access_denied()),
                    "ing-reseau" => match target {
                        NorthboundTarget::Server(p)
                            if p.is_root() || p.to_string().starts_with("/tailf-ncs:services") =>
                        {
                            Ok(())
                        }
                        _ => Err(Self::access_denied()),
                    },
                    _ => Ok(()),
                }
            }

            fn manage_service(
                &self,
                _: &Identity,
                request: ServiceRequest,
            ) -> FutureCore<'_, DeviceResult> {
                self.g().service_requests.push(request.clone());
                let text = match request {
                    ServiceRequest::CheckSync { point, key } => {
                        format!("service {point} {key}: in-sync\n")
                    }
                    ServiceRequest::Redeploy {
                        point,
                        key,
                        dry_run,
                    } => {
                        format!("re-deploy {point} {key} dry_run={dry_run}\ndone\n")
                    }
                    ServiceRequest::GetModifications { point, key } => {
                        format!("modifications for {point} {key}:\n  + asn 65001\n")
                    }
                    ServiceRequest::Undeploy {
                        point,
                        key,
                        dry_run,
                    } => {
                        format!("un-deploy {point} {key} dry_run={dry_run}\ndone\n")
                    }
                };
                Box::pin(std::future::ready(Ok(DeviceResult {
                    succeeded: true,
                    text,
                })))
            }
        }

        fn make_session(core: Arc<Lot4Core>, user: &str) -> SessionCli {
            let ctx = Arc::new(ListenersContext::new(
                core,
                Arc::new(DummyAuth),
                ListenerLimits::default(),
            ));
            let identity = Identity::new_value(
                user,
                Method::Password,
                IpAddr::from([127, 0, 0, 1]),
                Listener::Cli,
            )
            .with_session(1);
            let info = InfoSession {
                id: 1,
                identity,
                opened_at: Timestamp(0),
                rpc_received: 0,
                rpc_in_error: 0,
            };
            let mut terminal = TerminalParameters::by_default();
            terminal.lines = 0;
            SessionCli::new_value(ctx, info, terminal)
        }

        async fn run_cmd(session: &mut SessionCli, line: &str) -> (String, bool) {
            let out = session.receive_bytes(format!("{line}\r").as_bytes()).await;
            (String::from_utf8_lossy(&out.bytes).into_owned(), out.close)
        }

        #[tokio::test]
        async fn services_day2_commands_execute_with_nacm_and_crlf() {
            let core = Lot4Core::new(None);
            let mut admin = make_session(core.clone(), "admin");
            let _ = admin.opening_bytes();

            let (out, _) = run_cmd(&mut admin, "services check-sync l3vpn ACME").await;
            assert!(out.contains("service l3vpn ACME: in-sync\r\n"), "{out:?}");

            let (out, _) = run_cmd(&mut admin, "services re-deploy l3vpn ACME dry-run").await;
            assert!(
                out.contains("re-deploy l3vpn ACME dry_run=true\r\ndone\r\n"),
                "{out:?}"
            );

            let (out, _) = run_cmd(&mut admin, "services get-modifications l3vpn ACME").await;
            assert!(
                out.contains("modifications for l3vpn ACME:\r\n  + asn 65001\r\n"),
                "{out:?}"
            );

            let (out, _) = run_cmd(&mut admin, "services un-deploy l3vpn ACME dry-run").await;
            assert!(
                out.contains("un-deploy l3vpn ACME dry_run=true\r\ndone\r\n"),
                "{out:?}"
            );

            let (out, _) = run_cmd(&mut admin, "services un-deploy l3vpn ACME").await;
            assert!(
                out.contains("un-deploy l3vpn ACME dry_run=false\r\ndone\r\n"),
                "{out:?}"
            );

            assert!(matches!(
                parse_commit_queue_command("show commit-queue"),
                Some(Ok((
                    crate::tls::CommitQueueOperation::List,
                    crate::tls::AccessAction::Read
                )))
            ));
            assert!(matches!(
                parse_commit_queue_command("commit-queue queue-item 7 unlock"),
                Some(Ok((
                    crate::tls::CommitQueueOperation::Unlock(7),
                    crate::tls::AccessAction::Write
                )))
            ));

            // `do services ...` from configuration mode
            run_cmd(&mut admin, "configure").await;
            let (out, _) = run_cmd(&mut admin, "do services re-deploy l3vpn ACME").await;
            assert!(
                out.contains("re-deploy l3vpn ACME dry_run=false\r\n"),
                "{out:?}"
            );
            assert_eq!(core.g().service_requests.len(), 6);

            // Read-only `noc-n1`: allowed on check-sync/get-modifications, denied on re-deploy
            let mut noc = make_session(core, "noc-n1");
            let _ = noc.opening_bytes();
            let (ok_read, _) = run_cmd(&mut noc, "services check-sync l3vpn ACME").await;
            assert!(ok_read.contains("in-sync"), "{ok_read:?}");
            let (denied_write, _) = run_cmd(&mut noc, "services re-deploy l3vpn ACME").await;
            assert!(
                denied_write.contains("Error: access denied"),
                "{denied_write:?}"
            );
        }

        #[tokio::test]
        async fn configure_uses_authorize_may_write_and_empty_commit_prints_notice() {
            let core = Lot4Core::new(None);

            // `noc-n1` (strictly read-only) is refused on `configure` and `conf`
            let mut noc = make_session(core.clone(), "noc-n1");
            let _ = noc.opening_bytes();
            let (out, _) = run_cmd(&mut noc, "configure").await;
            assert!(out.contains("Error: access denied"), "{out:?}");
            assert_eq!(noc.prompt(), "nos# ");
            let (out2, _) = run_cmd(&mut noc, "conf").await;
            assert!(out2.contains("Error: access denied"), "{out2:?}");
            assert_eq!(noc.prompt(), "nos# ");

            // `ing-reseau` (`write-default: deny`, permit only on `/tailf-ncs:services`) enters `configure`
            let mut ing = make_session(core.clone(), "ing-reseau");
            let _ = ing.opening_bytes();
            let (out_ing, _) = run_cmd(&mut ing, "configure").await;
            assert!(!out_ing.contains("Error:"), "{out_ing:?}");
            assert_eq!(ing.prompt(), "nos(config)# ");

            // Empty commit prints `% No modifications to commit.` instead of `Commit finished.`
            core.g().plan_empty = true;
            let (empty1, _) = run_cmd(&mut ing, "commit").await;
            assert!(
                empty1.contains("% No modifications to commit."),
                "{empty1:?}"
            );
            assert!(!empty1.contains("Commit finished."), "{empty1:?}");

            core.g().plan_empty = false;
            core.g().empty_txn_error = true;
            let (empty2, _) = run_cmd(&mut ing, "commit").await;
            assert!(
                empty2.contains("% No modifications to commit."),
                "{empty2:?}"
            );

            // Ongoing `commit confirmed` MUST still call `confirm` and succeed!
            core.g().empty_txn_error = false;
            core.g().plan_empty = true;
            core.g().confirmation = Some(NorthConfirmationState {
                persist: None,
                seconds_remaining: 60,
                user: "ing-reseau".to_owned(),
            });
            let (confirmed, _) = run_cmd(&mut ing, "commit").await;
            assert!(confirmed.contains("Commit confirmed."), "{confirmed:?}");
            assert_eq!(core.g().confirmed_calls, 1);
        }

        #[tokio::test]
        async fn show_device_config_multi_device_running_and_commit_changes_with_deletions() {
            let core = Lot4Core::new(None);
            let r1 = DeviceId::new("r1").expect("id");
            let r2 = DeviceId::new("r2").expect("id");
            let secret_dev = DeviceId::new("r3-denied").expect("id");

            let mut t_r1_run = DataTree::new(dev_schema());
            t_r1_run
                .define_text(&DataPath::parse("/dev-cfg:system/hostname").unwrap(), "pe1")
                .unwrap();
            t_r1_run
                .define_text(
                    &DataPath::parse("/dev-cfg:system/domain").unwrap(),
                    "corp.net",
                )
                .unwrap();

            // In candidate on r1: `domain` is deleted (`no domain`), `hostname` unchanged
            let mut t_r1_cand = DataTree::new(dev_schema());
            t_r1_cand
                .define_text(&DataPath::parse("/dev-cfg:system/hostname").unwrap(), "pe1")
                .unwrap();

            let mut t_r2_run = DataTree::new(dev_schema());
            t_r2_run
                .define_text(&DataPath::parse("/dev-cfg:system/hostname").unwrap(), "pe2")
                .unwrap();
            let mut t_r2_cand = t_r2_run.clone();
            t_r2_cand
                .define_text(
                    &DataPath::parse("/dev-cfg:interfaces/interface[name='eth0']/mtu").unwrap(),
                    "9000",
                )
                .unwrap();

            let mut t_denied = DataTree::new(dev_schema());
            t_denied
                .define_text(
                    &DataPath::parse("/dev-cfg:system/hostname").unwrap(),
                    "hidden",
                )
                .unwrap();

            {
                let mut g = core.g();
                g.dev_running.insert(r1.clone(), t_r1_run);
                g.dev_candidate.insert(r1.clone(), t_r1_cand);
                g.dev_running.insert(r2.clone(), t_r2_run);
                g.dev_candidate.insert(r2.clone(), t_r2_cand);
                g.dev_running.insert(secret_dev.clone(), t_denied.clone());
                g.dev_candidate.insert(secret_dev.clone(), t_denied);
                g.denied_devices.push(secret_dev);
            }

            let mut s = make_session(core, "admin");
            let _ = s.opening_bytes();

            // 13.a: syntax/unknown target error in `show running-config` is NOT swallowed
            let (bad_show, _) = run_cmd(&mut s, "show running-config bogus-root").await;
            assert!(
                bad_show.contains("Error:"),
                "must report parse error: {bad_show:?}"
            );
            assert!(!bad_show.contains("pe1"), "{bad_show:?}");

            // 13.b: `show devices device r1 config` without subpath works
            let (dev_show, _) = run_cmd(&mut s, "show devices device r1 config").await;
            assert!(
                dev_show.contains("devices device r1 config"),
                "{dev_show:?}"
            );
            assert!(dev_show.contains("hostname pe1"), "{dev_show:?}");
            assert!(!dev_show.contains("pe2"), "{dev_show:?}");

            // 13.b: `show running-config` at root (even with empty server tree) renders r1 & r2, skips NACM-denied r3
            let (global_run, _) = run_cmd(&mut s, "show running-config").await;
            assert!(
                global_run.contains("devices device r1 config"),
                "{global_run:?}"
            );
            assert!(global_run.contains("hostname pe1"), "{global_run:?}");
            assert!(
                global_run.contains("devices device r2 config"),
                "{global_run:?}"
            );
            assert!(global_run.contains("hostname pe2"), "{global_run:?}");
            assert!(!global_run.contains("hidden"), "{global_run:?}");

            let (global_curly, _) =
                run_cmd(&mut s, "show running-config | display curly-braces").await;
            assert!(
                global_curly.contains("devices device r1 config {"),
                "{global_curly:?}"
            );

            // 13.c: `show configuration commit changes` includes r1 deletion (`no domain corp.net`) and r2 addition
            let (changes, _) = run_cmd(&mut s, "show configuration commit changes").await;
            assert!(changes.contains("devices device r1 config"), "{changes:?}");
            assert!(
                changes.contains("no domain corp.net"),
                "deletion must be visible: {changes:?}"
            );
            assert!(changes.contains("devices device r2 config"), "{changes:?}");
            assert!(changes.contains("mtu 9000"), "{changes:?}");
        }

        #[tokio::test]
        async fn commit_list_rollback_and_ergonomics_work_end_to_end() {
            let core = Lot4Core::new(Some("nos-demo"));
            let tx1 = IdTransaction::from_value(10);
            let tx2 = IdTransaction::from_value(11);
            let r1 = DeviceId::new("r1").expect("id");
            let fp = PlanFingerprint::from_bytes([1; 32]);
            {
                let mut g = core.g();
                // Interleave internal markers and per-device sub-commits between two user commits
                g.history = vec![
                    CommitSummary {
                        number_value: CommitNumber(6),
                        author: "nos-txn".to_owned(),
                        timestamp: Timestamp(6_000),
                        message: start_message(tx2, &r1, &fp),
                        devices: Vec::new(),
                    },
                    CommitSummary {
                        number_value: CommitNumber(5),
                        author: "admin".to_owned(),
                        timestamp: Timestamp(5_000),
                        message: commit_message("cli commit comment add bgp label chg-2", tx2),
                        devices: vec![r1.clone()],
                    },
                    CommitSummary {
                        number_value: CommitNumber(4),
                        author: "nos-txn".to_owned(),
                        timestamp: Timestamp(4_000),
                        message: device_failure_message(tx2, &r1, EffectOnDevice::Unchanged),
                        devices: vec![r1.clone()],
                    },
                    CommitSummary {
                        number_value: CommitNumber(3),
                        author: "nos-txn".to_owned(),
                        timestamp: Timestamp(3_000),
                        message: start_message(tx1, &r1, &fp),
                        devices: Vec::new(),
                    },
                    CommitSummary {
                        number_value: CommitNumber(2),
                        author: "admin".to_owned(),
                        timestamp: Timestamp(2_000),
                        message: commit_message("cli commit comment init core label chg-1", tx1),
                        devices: vec![r1],
                    },
                ];
            }

            let mut s = make_session(core.clone(), "admin");
            let opening = String::from_utf8_lossy(&s.opening_bytes()).into_owned();
            // 20.a: custom host_name prompt
            assert!(opening.ends_with("nos-demo# "), "{opening:?}");
            assert_eq!(s.prompt(), "nos-demo# ");

            // 20.d: operational help
            let (op_help, _) = run_cmd(&mut s, "help").await;
            assert!(
                op_help.contains("services check-sync|re-deploy|get-modifications")
                    && op_help.contains("quit")
                    && op_help.contains("show commit list"),
                "{op_help:?}"
            );

            // Enter configuration mode: prompt, config-load prompt, config help
            run_cmd(&mut s, "configure").await;
            assert_eq!(s.prompt(), "nos-demo(config)# ");
            let (cfg_help, _) = run_cmd(&mut s, "help").await;
            assert!(
                cfg_help.contains("rollback configuration <n>")
                    && cfg_help.contains("do <operational-command>")
                    && cfg_help.contains("load merge terminal"),
                "{cfg_help:?}"
            );

            // 20.c & 14.a/b/c: `do show commit list` and `do show history` in configuration mode
            let (clist, _) = run_cmd(&mut s, "do show commit list").await;
            assert!(
                clist.contains("chg-2") && clist.contains("add bgp"),
                "{clist:?}"
            );
            assert!(
                clist.contains("chg-1") && clist.contains("init core"),
                "{clist:?}"
            );
            assert!(
                !clist.contains("??"),
                "no transaction footer control chars: {clist:?}"
            );
            assert!(
                !clist.contains("nos-txn"),
                "markers filtered out: {clist:?}"
            );

            let (dohist, _) = run_cmd(&mut s, "do show history").await;
            assert!(dohist.contains("configure"), "{dohist:?}");

            // 14.c: `rollback configuration 1` skips markers (6, 4, 3) and rolls back to user commit #2!
            let (rb, _) = run_cmd(&mut s, "rollback configuration 1").await;
            assert!(
                rb.contains("Rollback to commit 2 prepared (index 1)"),
                "{rb:?}"
            );
            assert_eq!(core.g().rolled_back_to, Some(CommitNumber(2)));

            // `rollback configuration id <commit>` targets an explicit commit number directly.
            let (rb_id, _) = run_cmd(&mut s, "rollback configuration id 5").await;
            assert!(rb_id.contains("Rollback to commit 5 prepared"), "{rb_id:?}");
            assert_eq!(core.g().rolled_back_to, Some(CommitNumber(5)));

            // 20.e: deduplicated `kickers` in `known_block_roots` at root + submode `config-services` error
            let (root_err, _) = run_cmd(&mut s, "bof {}").await;
            assert!(
                root_err.contains(
                    "unknown element 'bof' at the configuration root (known: kickers, services)"
                ),
                "{root_err:?}"
            );
            run_cmd(&mut s, "services").await;
            assert_eq!(s.prompt(), "nos-demo(config-services)# ");
            let (sub_err, _) = run_cmd(&mut s, "services {}").await;
            assert!(
                sub_err.contains("unknown element 'services' under services (known: l3vpn) (use 'top' to return to root)"),
                "{sub_err:?}"
            );

            // 20.b: `quit` in configuration mode returns to operational; `quit` in operational closes session
            let (_, closed_cfg) = run_cmd(&mut s, "quit").await;
            assert!(!closed_cfg);
            assert_eq!(s.prompt(), "nos-demo# ");
            let (bye, closed_op) = run_cmd(&mut s, "quit").await;
            assert!(closed_op, "{bye:?}");
            assert!(bye.contains("Session closed."), "{bye:?}");
        }

        #[tokio::test]
        async fn service_proposals_and_readonly_operational_commands_cover_all_branches() {
            let core = Lot4Core::new(None);

            // Read-only `noc-n1` can still run `help` in operational mode, while `commit` gets access denied,
            // and `services ?` omits `re-deploy`.
            let mut noc = make_session(core.clone(), "noc-n1");
            let _ = noc.opening_bytes();
            let (noc_help, _) = run_cmd(&mut noc, "help").await;
            assert!(noc_help.contains("show"), "{noc_help:?}");
            let (noc_commit, _) = run_cmd(&mut noc, "commit").await;
            assert!(
                noc_commit.contains("Error: access denied"),
                "{noc_commit:?}"
            );
            let noc_props = noc.service_proposals("services ?").expect("noc proposals");
            let noc_names: Vec<&str> = noc_props.iter().map(|p| p.text.as_str()).collect();
            assert_eq!(noc_names, vec!["check-sync", "get-modifications"]);

            // Admin proposals across operational and `do services ...` in configuration mode.
            let mut admin = make_session(core, "admin");
            let _ = admin.opening_bytes();
            assert!(admin.service_proposals("services").is_none());
            let all_props = admin
                .service_proposals("services ")
                .expect("admin proposals");
            let all_names: Vec<&str> = all_props.iter().map(|p| p.text.as_str()).collect();
            assert_eq!(
                all_names,
                vec!["check-sync", "get-modifications", "re-deploy", "un-deploy"]
            );
            let filtered = admin
                .service_proposals("services re")
                .expect("prefix proposals");
            assert_eq!(filtered.len(), 1);
            assert_eq!(filtered[0].text, "re-deploy");
            assert!(admin.service_proposals("services bogus ").is_none());
            let pt_props = admin
                .service_proposals("services check-sync ")
                .expect("point proposal");
            assert_eq!(pt_props[0].text, "<service-point>");
            let key_props = admin
                .service_proposals("services check-sync l3vpn ")
                .expect("key proposal");
            assert_eq!(key_props[0].text, "<key>");
            let dry_space = admin
                .service_proposals("services re-deploy l3vpn VPN1 ")
                .expect("dry-run proposal");
            assert_eq!(dry_space[0].text, "dry-run");
            let dry_pref = admin
                .service_proposals("services re-deploy l3vpn VPN1 dr")
                .expect("dry-run prefix proposal");
            assert_eq!(dry_pref[0].text, "dry-run");
            assert!(
                admin
                    .service_proposals("services check-sync l3vpn VPN1 ")
                    .expect("no extra args")
                    .is_empty()
            );

            // In configuration mode, bare `services ` is schema navigation (None), `do services ` completes Day-2.
            run_cmd(&mut admin, "configure").await;
            assert!(admin.service_proposals("services ").is_none());
            let do_props = admin
                .service_proposals("do services ")
                .expect("do services proposals");
            assert_eq!(do_props.len(), 4);

            // Usage errors for malformed `services` commands.
            let (u1, _) = run_cmd(&mut admin, "do services check-sync only-point").await;
            assert!(u1.contains("usage: services check-sync"), "{u1:?}");
            let (u2, _) = run_cmd(&mut admin, "do services get-modifications").await;
            assert!(u2.contains("usage: services get-modifications"), "{u2:?}");
            let (u3, _) = run_cmd(&mut admin, "do services re-deploy p k badflag").await;
            assert!(u3.contains("usage: services re-deploy"), "{u3:?}");
        }
    }
}
