//! MCP tools: what an assistant may read and preview.
//!
//! Every tool runs with the caller's [`Identity`] through the [`crate::tls::Core`] facade or the
//! RESTCONF data layer, so NACM, secret masking, cluster rules and audit logging apply exactly
//! as for a human on RESTCONF. The `nos_plan_*` tools build a `dry-run` request themselves: they
//! cannot be turned into a real change by their arguments.
//!
//! Input errors and refusals are **tool execution errors** (`isError: true`) so that the model
//! can correct itself; only an unknown tool is a protocol error.

use serde_json::{Value, json};

use super::McpMode;
use super::protocol::Era;
use crate::restconf::data::{RestconfRequest, extract_device, process, read_at};
use crate::restconf::request::HttpMethod;
use crate::tls::{
    AccessAction, AlarmQuery, DeviceRequest, Identity, ListenersContext, NorthboundTarget,
    ReadVersion, ServiceRequest,
};
use nos_data::path::DataPath;
use nos_store::engine::{CommitNumber, DeviceId};

/// How long clients may cache `tools/list` and `server/discover` (the list changes only with
/// the mode, which an operator can change at any time).
pub const LIST_TTL_MS: u64 = 30_000;

/// Longest path argument accepted.
const MAX_PATH_BYTES: usize = 2048;
/// Longest `value` argument of `nos_plan_change`, serialized.
const MAX_VALUE_BYTES: usize = 256 * 1024;
/// Longest free text (commit message, alarm text, description) returned per item.
const MAX_ITEM_TEXT: usize = 2_000;

/// Static description of one tool.
#[derive(Debug)]
pub struct Tool {
    /// Tool name (stable API).
    pub name: &'static str,
    /// Lowest mode in which the tool is available.
    pub level: McpMode,
    title: &'static str,
    description: &'static str,
    /// Whether the tool contacts the managed devices (MCP `openWorldHint`).
    contacts_devices: bool,
    input: fn() -> Value,
    output: fn() -> Value,
}

const TOOLS: [Tool; 11] = [
    Tool {
        name: "nos_list_devices",
        level: McpMode::Read,
        title: "List managed devices",
        description: "Lists the devices managed by NOS that the caller may see, with address, \
                      port, device profile (NED) and last known sync state. Use `filter` to keep \
                      names containing a substring.",
        contacts_devices: false,
        input: input_list_devices,
        output: output_list_devices,
    },
    Tool {
        name: "nos_get_data",
        level: McpMode::Read,
        title: "Read configuration or state",
        description: "Reads a subtree of the NOS data tree in RFC 7951 JSON. `path` uses RESTCONF \
                      syntax relative to /restconf/data, e.g. \
                      `tailf-ncs:devices/device=pe-paris/config/ietf-interfaces:interfaces`. \
                      `content` selects config (default), nonconfig (operational state) or all. \
                      Use `depth` or `fields` to keep answers small. `at_commit` (commit number \
                      from nos_list_commits) or `at_time` (RFC 3339) read the configuration as it \
                      was in the past.",
        contacts_devices: false,
        input: input_get_data,
        output: output_data,
    },
    Tool {
        name: "nos_list_commits",
        level: McpMode::Read,
        title: "List recent commits",
        description: "Lists the most recent configuration commits (number, author, time, \
                      message, devices touched), newest first. Use `device` to keep the commits \
                      that touched one device. A commit number can be passed to nos_get_data \
                      `at_commit` to see the configuration of that time.",
        contacts_devices: false,
        input: input_list_commits,
        output: output_list_commits,
    },
    Tool {
        name: "nos_check_sync",
        level: McpMode::Read,
        title: "Check device sync",
        description: "Asks one device whether its configuration still matches what NOS last \
                      synchronized (contacts the device; read only).",
        contacts_devices: true,
        input: input_device,
        output: output_text,
    },
    Tool {
        name: "nos_compare_config",
        level: McpMode::Read,
        title: "Compare device configuration",
        description: "Reads the live configuration of one device and shows its differences with \
                      the configuration NOS holds (contacts the device; read only; secrets \
                      masked).",
        contacts_devices: true,
        input: input_device,
        output: output_text,
    },
    Tool {
        name: "nos_list_alarms",
        level: McpMode::Read,
        title: "List alarms",
        description: "Lists alarms of the NOS alarm table, most recent change first. By default \
                      only active (not cleared) alarms. Filter by `device` or minimum \
                      `severity`.",
        contacts_devices: false,
        input: input_list_alarms,
        output: output_list_alarms,
    },
    Tool {
        name: "nos_describe_schema",
        level: McpMode::Read,
        title: "Describe a YANG schema node",
        description: "Describes the YANG schema at `path` (same syntax as nos_get_data; list keys \
                      may be omitted): node kind, type, constraints, keys, defaults, description \
                      and direct children. An empty path lists the top-level nodes. Paths under \
                      tailf-ncs:devices/device=<name>/config use the device's own models. Use it \
                      before nos_plan_change to build a valid value.",
        contacts_devices: false,
        input: input_describe_schema,
        output: output_schema,
    },
    Tool {
        name: "nos_service_check_sync",
        level: McpMode::Read,
        title: "Check service sync",
        description: "Checks whether the devices touched by one service instance still hold \
                      what the service wrote, and lists the drifts.",
        contacts_devices: false,
        input: input_service,
        output: output_text,
    },
    Tool {
        name: "nos_service_get_modifications",
        level: McpMode::Read,
        title: "Show service modifications",
        description: "Shows the device configuration owned by one service instance.",
        contacts_devices: false,
        input: input_service,
        output: output_text,
    },
    Tool {
        name: "nos_plan_change",
        level: McpMode::Propose,
        title: "Preview a configuration change",
        description: "Computes, WITHOUT APPLYING ANYTHING, what NOS would send to the devices for \
                      a change of the configuration: `operation` merge (RESTCONF PATCH), replace \
                      (PUT) or delete (DELETE) at `path`, with `value` the RFC 7951 JSON body for \
                      merge and replace, e.g. {\"ietf-interfaces:interface\":[{\"name\":\"eth0\",\
                      \"mtu\":9000}]}. All validations, access rights and security rules of a \
                      real change are checked. The result is a proposal for a human, who applies \
                      it through the usual NOS workflow.",
        contacts_devices: false,
        input: input_plan_change,
        output: output_plan,
    },
    Tool {
        name: "nos_plan_service_redeploy",
        level: McpMode::Propose,
        title: "Preview a service re-deploy",
        description: "Computes, WITHOUT APPLYING ANYTHING, the device changes a re-deploy of one \
                      service instance would make (useful after nos_service_check_sync reports \
                      drifts).",
        contacts_devices: false,
        input: input_service,
        output: output_text,
    },
];

/// Finds a tool by name.
pub fn find(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|tool| tool.name == name)
}

impl Tool {
    fn to_json(&self, era: Era) -> Value {
        let mut tool = json!({
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": (self.input)(),
            "annotations": {
                "title": self.title,
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": self.contacts_devices,
            },
        });
        if era != Era::Legacy("2025-03-26")
            && let Some(object) = tool.as_object_mut()
        {
            object.insert("outputSchema".to_owned(), (self.output)());
        }
        tool
    }
}

/// `tools/list` result for `mode` (the plan tools only in `propose` mode). The order is fixed.
pub fn list_result(mode: McpMode, era: Era) -> Value {
    let tools: Vec<Value> = TOOLS
        .iter()
        .filter(|tool| tool.level <= mode)
        .map(|tool| tool.to_json(era))
        .collect();
    match era {
        Era::Modern => json!({ "tools": tools, "ttlMs": LIST_TTL_MS, "cacheScope": "private" }),
        Era::Legacy(_) => json!({ "tools": tools }),
    }
}

/// Result of a tool call.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolOutcome {
    /// Structured result (matches the tool's output schema), absent for errors.
    pub structured: Option<Value>,
    /// Text for the model (JSON copy of `structured`, or the error message).
    pub text: String,
    /// Tool execution error.
    pub is_error: bool,
}

impl ToolOutcome {
    /// Tool execution error with `message` (already free of secrets).
    pub fn error(message: String) -> ToolOutcome {
        ToolOutcome {
            structured: None,
            text: message,
            is_error: true,
        }
    }

    fn success(structured: Value) -> ToolOutcome {
        ToolOutcome {
            text: structured.to_string(),
            structured: Some(structured),
            is_error: false,
        }
    }

    /// `CallToolResult` JSON.
    pub fn into_json(self) -> Value {
        let mut result = json!({
            "content": [{ "type": "text", "text": self.text }],
            "isError": self.is_error,
        });
        if let (Some(structured), Some(object)) = (self.structured, result.as_object_mut()) {
            object.insert("structuredContent".to_owned(), structured);
        }
        result
    }
}

/// Runs `tool` for `identity`. The result larger than `max_bytes` becomes an error asking for a
/// narrower request.
pub async fn call(
    context: &ListenersContext,
    identity: &Identity,
    tool: &Tool,
    arguments: &Value,
    max_bytes: usize,
) -> ToolOutcome {
    let args = Args(arguments);
    let outcome = match tool.name {
        "nos_list_devices" => list_devices(context, identity, &args).await,
        "nos_get_data" => get_data(context, identity, &args).await,
        "nos_list_commits" => list_commits(context, identity, &args).await,
        "nos_check_sync" => device_request(context, identity, &args, false).await,
        "nos_compare_config" => device_request(context, identity, &args, true).await,
        "nos_list_alarms" => list_alarms(context, identity, &args).await,
        "nos_describe_schema" => describe_schema(context, identity, &args).await,
        "nos_service_check_sync" => service(context, identity, &args, ServiceOp::CheckSync).await,
        "nos_service_get_modifications" => {
            service(context, identity, &args, ServiceOp::Modifications).await
        }
        "nos_plan_change" => plan_change(context, identity, &args).await,
        "nos_plan_service_redeploy" => service(context, identity, &args, ServiceOp::Redeploy).await,
        _ => Err(format!("Unknown tool: {}", tool.name)),
    };
    match outcome {
        Ok(structured) => {
            let outcome = ToolOutcome::success(structured);
            if outcome.text.len() > max_bytes {
                ToolOutcome::error(format!(
                    "The result ({} bytes) exceeds the {max_bytes} bytes allowed. Narrow the \
                     request (a deeper path, `depth`, `fields`, `filter` or a lower `limit`).",
                    outcome.text.len()
                ))
            } else {
                outcome
            }
        }
        Err(message) => ToolOutcome::error(message),
    }
}

// ---------------------------------------------------------------------------------------------
// Argument checking (mirrors the input schemas; refusals are tool errors).

struct Args<'a>(&'a Value);

impl Args<'_> {
    fn only(&self, allowed: &[&str]) -> Result<(), String> {
        if let Some(object) = self.0.as_object() {
            for key in object.keys() {
                if !allowed.contains(&key.as_str()) {
                    let shown: String = key.chars().take(64).collect();
                    return Err(format!(
                        "Unknown argument `{shown}`. Allowed: {}",
                        allowed.join(", ")
                    ));
                }
            }
        }
        Ok(())
    }

    fn text(&self, key: &str, max: usize) -> Result<Option<String>, String> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text))
                if text.len() <= max && !text.chars().any(char::is_control) =>
            {
                Ok(Some(text.clone()))
            }
            Some(Value::String(_)) => Err(format!(
                "`{key}` must be at most {max} bytes, without control characters"
            )),
            Some(_) => Err(format!("`{key}` must be a string")),
        }
    }

    fn required_text(&self, key: &str, max: usize) -> Result<String, String> {
        match self.text(key, max)? {
            Some(text) if !text.is_empty() => Ok(text),
            _ => Err(format!("`{key}` is required")),
        }
    }

    fn integer(&self, key: &str, min: u64, max: u64) -> Result<Option<u64>, String> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => match value.as_u64() {
                Some(n) if (min..=max).contains(&n) => Ok(Some(n)),
                _ => Err(format!("`{key}` must be an integer from {min} to {max}")),
            },
        }
    }

    fn boolean(&self, key: &str) -> Result<Option<bool>, String> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(format!("`{key}` must be a boolean")),
        }
    }

    fn choice(&self, key: &str, allowed: &[&'static str]) -> Result<Option<&'static str>, String> {
        match self.text(key, 64)? {
            None => Ok(None),
            Some(text) => allowed
                .iter()
                .find(|a| **a == text)
                .copied()
                .map(Some)
                .ok_or_else(|| format!("`{key}` must be one of: {}", allowed.join(", "))),
        }
    }

    fn device(&self, key: &str) -> Result<Option<DeviceId>, String> {
        match self.text(key, 64)? {
            None => Ok(None),
            Some(name) => DeviceId::new(&name)
                .map(Some)
                .map_err(|_| format!("`{key}` is not a valid device name")),
        }
    }
}

/// RESTCONF data path relative to `/restconf/data`, safe to put in a URI built by this module:
/// no query, fragment, whitespace or backslash.
fn data_path(args: &Args<'_>, required: bool) -> Result<String, String> {
    let raw = if required {
        args.required_text("path", MAX_PATH_BYTES)?
    } else {
        args.text("path", MAX_PATH_BYTES)?.unwrap_or_default()
    };
    let trimmed = raw.trim();
    let relative = trimmed
        .strip_prefix("/restconf/data")
        .or_else(|| trimmed.strip_prefix("restconf/data"))
        .unwrap_or(trimmed)
        .trim_start_matches('/')
        .trim_end_matches('/');
    if relative
        .chars()
        .any(|c| matches!(c, '?' | '#' | '\\') || c.is_whitespace() || !c.is_ascii())
    {
        return Err(
            "`path` must be a RESTCONF data path (percent-encode key values; no query, `#`, \
             spaces or non-ASCII characters)"
                .to_owned(),
        );
    }
    if relative
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
    {
        return Err("`path` must not contain `.` or `..` segments".to_owned());
    }
    if required && relative.is_empty() {
        return Err("`path` must designate a node below the datastore root".to_owned());
    }
    Ok(relative.to_owned())
}

fn bounded(text: &str, max: usize) -> String {
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    if clean.len() <= max {
        return clean;
    }
    let mut end = max;
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… [truncated]", &clean[..end])
}

fn device_target(id: &DeviceId) -> NorthboundTarget {
    NorthboundTarget::Device {
        id: id.clone(),
        path: DataPath::root(),
    }
}

fn may_read_device(context: &ListenersContext, identity: &Identity, id: &DeviceId) -> bool {
    context
        .core
        .authorize(identity, AccessAction::Read, &device_target(id))
        .is_ok()
}

// ---------------------------------------------------------------------------------------------
// Tools.

async fn list_devices(
    context: &ListenersContext,
    identity: &Identity,
    args: &Args<'_>,
) -> Result<Value, String> {
    args.only(&["filter", "limit"])?;
    let filter = args.text("filter", 64)?;
    let limit = args.integer("limit", 1, 1_000)?.unwrap_or(200) as usize;
    let inventory = context
        .core
        .list_inventory(identity)
        .await
        .map_err(|e| e.to_string())?;
    let matching: Vec<_> = inventory
        .into_iter()
        .filter(|d| filter.as_deref().is_none_or(|f| d.id.as_str().contains(f)))
        .filter(|d| may_read_device(context, identity, &d.id))
        .collect();
    let total = matching.len();
    let devices: Vec<Value> = matching
        .into_iter()
        .take(limit)
        .map(|d| {
            json!({
                "name": d.id.as_str(),
                "address": d.address,
                "port": d.port,
                "profile": d.profile,
                "sync": d.sync,
            })
        })
        .collect();
    Ok(json!({ "devices": devices, "total": total, "truncated": total > limit }))
}

fn restconf_error(status: u16, body: &[u8]) -> String {
    let messages: Vec<String> = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("ietf-restconf:errors")
                .and_then(|e| e.get("error"))
                .and_then(Value::as_array)
                .map(|errors| {
                    errors
                        .iter()
                        .filter_map(|e| {
                            let message = e.get("error-message").and_then(Value::as_str);
                            let tag = e.get("error-tag").and_then(Value::as_str);
                            let path = e.get("error-path").and_then(Value::as_str);
                            match (tag, message) {
                                (None, None) => None,
                                _ => Some(format!(
                                    "{}{}{}",
                                    tag.unwrap_or("error"),
                                    message.map(|m| format!(": {m}")).unwrap_or_default(),
                                    path.map(|p| format!(" (at {p})")).unwrap_or_default()
                                )),
                            }
                        })
                        .collect()
                })
        })
        .unwrap_or_default();
    let detail = if messages.is_empty() {
        match status {
            401 | 403 => "access denied".to_owned(),
            404 => "no data at this path".to_owned(),
            _ => "request failed".to_owned(),
        }
    } else {
        messages.join("; ")
    };
    bounded(
        &format!("NOS refused the request ({status}): {detail}"),
        MAX_ITEM_TEXT,
    )
}

fn synthetic(
    identity: &Identity,
    method: HttpMethod,
    uri: String,
    body: Vec<u8>,
) -> RestconfRequest {
    let mut in_headers = vec![("Accept".to_owned(), "application/yang-data+json".to_owned())];
    if !body.is_empty() {
        in_headers.push((
            "Content-Type".to_owned(),
            "application/yang-data+json".to_owned(),
        ));
    }
    RestconfRequest {
        method,
        uri,
        in_headers,
        body,
        identity: identity.clone(),
    }
}

async fn get_data(
    context: &ListenersContext,
    identity: &Identity,
    args: &Args<'_>,
) -> Result<Value, String> {
    args.only(&[
        "path",
        "content",
        "depth",
        "fields",
        "with_defaults",
        "at_commit",
        "at_time",
    ])?;
    let path = data_path(args, false)?;
    let content = args.choice("content", &["config", "nonconfig", "all"])?;
    let depth = args.integer("depth", 1, 65_535)?;
    let fields = args.text("fields", 1_024)?;
    let with_defaults = args.choice("with_defaults", &["explicit", "trim", "report-all"])?;
    let at_commit = args.integer("at_commit", 1, u64::MAX)?;
    let at_time = args.text("at_time", 64)?;
    let version = match (at_commit, at_time) {
        (Some(_), Some(_)) => return Err("give `at_commit` or `at_time`, not both".to_owned()),
        (Some(n), None) => ReadVersion::Commit(CommitNumber(n)),
        (None, Some(t)) => ReadVersion::Instant(
            crate::commands::parse_instant(&t)
                .map_err(|_| "`at_time` must be RFC 3339, e.g. 2026-12-18T08:00:00Z".to_owned())?,
        ),
        (None, None) => ReadVersion::Current,
    };
    let historical = version != ReadVersion::Current;
    if historical && content.is_some_and(|c| c != "config") {
        return Err("past versions hold configuration only: use content=config".to_owned());
    }
    if let Some(fields) = &fields
        && fields
            .chars()
            .any(|c| matches!(c, '?' | '#' | '&' | '\\') || c.is_whitespace())
    {
        return Err("`fields` must not contain `?`, `#`, `&`, `\\` or spaces".to_owned());
    }
    let mut query = vec![format!("content={}", content.unwrap_or("config"))];
    if let Some(depth) = depth {
        query.push(format!("depth={depth}"));
    }
    if let Some(fields) = &fields {
        query.push(format!("fields={fields}"));
    }
    if let Some(mode) = with_defaults {
        query.push(format!("with-defaults={mode}"));
    }
    let uri = if path.is_empty() {
        format!("/restconf/data?{}", query.join("&"))
    } else {
        format!("/restconf/data/{path}?{}", query.join("&"))
    };
    let request = synthetic(identity, HttpMethod::Get, uri, Vec::new());
    let response = read_at(context, &request, version).await;
    if response.status == 204 {
        return Ok(json!({ "path": path, "data": {} }));
    }
    if response.status != 200 {
        return Err(restconf_error(response.status, &response.body));
    }
    let data: Value = serde_json::from_slice(&response.body)
        .map_err(|_| "NOS returned data that is not JSON".to_owned())?;
    let mut result = json!({ "path": path, "data": data });
    if let (Some(object), Some(n)) = (result.as_object_mut(), at_commit) {
        object.insert("at_commit".to_owned(), json!(n));
    }
    if let ReadVersion::Instant(t) = version
        && let Some(object) = result.as_object_mut()
    {
        object.insert(
            "at_time".to_owned(),
            json!(crate::commands::format_timestamp(t)),
        );
    }
    Ok(result)
}

async fn list_commits(
    context: &ListenersContext,
    identity: &Identity,
    args: &Args<'_>,
) -> Result<Value, String> {
    args.only(&["limit", "device"])?;
    let limit = args.integer("limit", 1, 500)?.unwrap_or(50) as usize;
    let device = args.device("device")?;
    if let Some(id) = &device
        && !may_read_device(context, identity, id)
    {
        return Err(format!("access denied to device {id}"));
    }
    // A device filter scans a deeper history window to still find `limit` matches.
    let window = if device.is_some() { 5_000 } else { limit };
    let history = context
        .core
        .history_log(identity, window)
        .await
        .map_err(|e| e.to_string())?;
    let mut commits = Vec::new();
    for summary in history {
        if commits.len() >= limit {
            break;
        }
        if device
            .as_ref()
            .is_some_and(|id| !summary.devices.contains(id))
        {
            continue;
        }
        let visible: Vec<&str> = summary
            .devices
            .iter()
            .filter(|id| may_read_device(context, identity, id))
            .map(DeviceId::as_str)
            .collect();
        // A commit that only touched devices hidden from the caller is hidden too.
        if !summary.devices.is_empty() && visible.is_empty() {
            continue;
        }
        commits.push(json!({
            "number": summary.number_value.0,
            "author": bounded(&summary.author, 256),
            "time": crate::commands::format_timestamp(summary.timestamp),
            "message": bounded(&summary.message, MAX_ITEM_TEXT),
            "devices": visible,
            "hidden_devices": summary.devices.len() - visible.len(),
        }));
    }
    Ok(json!({ "commits": commits }))
}

async fn device_request(
    context: &ListenersContext,
    identity: &Identity,
    args: &Args<'_>,
    compare: bool,
) -> Result<Value, String> {
    args.only(&["device"])?;
    let id = args
        .device("device")?
        .ok_or_else(|| "`device` is required".to_owned())?;
    let request = if compare {
        DeviceRequest::CompareConfig(id.clone())
    } else {
        DeviceRequest::CheckSync(id.clone())
    };
    let result = context
        .core
        .manage_device(identity, request)
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "subject": id.as_str(),
        "succeeded": result.succeeded,
        "text": bounded(&result.text, 512 * 1024),
    }))
}

async fn list_alarms(
    context: &ListenersContext,
    identity: &Identity,
    args: &Args<'_>,
) -> Result<Value, String> {
    args.only(&["device", "active_only", "severity", "limit"])?;
    let query = AlarmQuery {
        device: args.device("device")?,
        active_only: args.boolean("active_only")?.unwrap_or(true),
        severity_min: args
            .choice(
                "severity",
                &["indeterminate", "warning", "minor", "major", "critical"],
            )?
            .map(str::to_owned),
        limit: args.integer("limit", 1, 1_000)?.unwrap_or(100) as usize,
    };
    let alarms = context
        .core
        .list_alarms(identity, &query)
        .await
        .map_err(|e| e.to_string())?;
    let rows: Vec<Value> = alarms
        .into_iter()
        .take(query.limit)
        .map(|a| {
            json!({
                "device": a.device,
                "managed_object": bounded(&a.managed_object, 256),
                "type": a.alarm_type,
                "specific_problem": bounded(&a.specific_problem, 256),
                "severity": a.severity,
                "cleared": a.cleared,
                "last_change": a.last_change,
                "text": bounded(&a.text, MAX_ITEM_TEXT),
            })
        })
        .collect();
    Ok(json!({ "alarms": rows }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceOp {
    CheckSync,
    Modifications,
    Redeploy,
}

async fn service(
    context: &ListenersContext,
    identity: &Identity,
    args: &Args<'_>,
    op: ServiceOp,
) -> Result<Value, String> {
    args.only(&["service_point", "key"])?;
    let point = args.required_text("service_point", 256)?;
    let key = args.required_text("key", 1_024)?;
    let subject = format!("{point}[{key}]");
    let request = match op {
        ServiceOp::CheckSync => ServiceRequest::CheckSync { point, key },
        ServiceOp::Modifications => ServiceRequest::GetModifications { point, key },
        // Always a dry run: this tool never re-deploys.
        ServiceOp::Redeploy => ServiceRequest::Redeploy {
            point,
            key,
            dry_run: true,
        },
    };
    let result = context
        .core
        .manage_service(identity, request)
        .await
        .map_err(|e| e.to_string())?;
    let mut value = json!({
        "subject": subject,
        "succeeded": result.succeeded,
        "text": bounded(&result.text, 512 * 1024),
    });
    if op == ServiceOp::Redeploy
        && let Some(object) = value.as_object_mut()
    {
        object.insert("applied".to_owned(), json!(false));
    }
    Ok(value)
}

async fn plan_change(
    context: &ListenersContext,
    identity: &Identity,
    args: &Args<'_>,
) -> Result<Value, String> {
    args.only(&["operation", "path", "value", "format"])?;
    let operation = args
        .choice("operation", &["merge", "replace", "delete"])?
        .ok_or_else(|| "`operation` is required (merge, replace or delete)".to_owned())?;
    let path = data_path(args, true)?;
    let format = args
        .choice("format", &["native", "cli"])?
        .unwrap_or("native");
    let (method, body) = match operation {
        "delete" => {
            if args.0.get("value").is_some_and(|v| !v.is_null()) {
                return Err("`value` must be absent for delete".to_owned());
            }
            (HttpMethod::Delete, Vec::new())
        }
        _ => {
            let Some(value @ Value::Object(_)) = args.0.get("value") else {
                return Err(format!(
                    "`value` (an RFC 7951 JSON object) is required for {operation}"
                ));
            };
            let body = serde_json::to_vec(value).map_err(|_| "`value` is not JSON".to_owned())?;
            if body.len() > MAX_VALUE_BYTES {
                return Err(format!("`value` must be at most {MAX_VALUE_BYTES} bytes"));
            }
            let method = if operation == "merge" {
                HttpMethod::Patch
            } else {
                HttpMethod::Put
            };
            (method, body)
        }
    };
    // The query is fixed here: the dry run cannot be removed by any argument.
    let uri = format!("/restconf/data/{path}?dry-run={format}");
    let request = synthetic(identity, method, uri, body);
    let response = process(context, &request).await;
    if response.status != 200 {
        return Err(restconf_error(response.status, &response.body));
    }
    let result: Value = serde_json::from_slice(&response.body)
        .map_err(|_| "NOS returned a plan that is not JSON".to_owned())?;
    let Some(dry_run) = result.get("dry-run-result") else {
        tracing::error!(target: "nos::mcp", "dry-run request answered without dry-run-result");
        return Err("NOS did not return a plan preview".to_owned());
    };
    let devices: Vec<Value> = match dry_run.get(format) {
        Some(Value::Object(native)) => native
            .get("device")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let text = dry_run
        .pointer("/cli/local-node/data")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let changes = if format == "cli" {
        text.as_deref().is_some_and(|t| !t.trim().is_empty())
    } else {
        devices.iter().any(|d| {
            d.get("data")
                .and_then(Value::as_str)
                .is_some_and(|t| !t.trim().is_empty())
        })
    };
    let mut plan = json!({
        "operation": operation,
        "path": path,
        "applied": false,
        "has_changes": changes,
        "format": format,
    });
    if let Some(object) = plan.as_object_mut() {
        if format == "cli" {
            object.insert("text".to_owned(), json!(text.unwrap_or_default()));
        } else {
            object.insert("devices".to_owned(), Value::Array(devices));
        }
        object.insert(
            "next_step".to_owned(),
            json!("Nothing was applied. A human must review and apply this change through NOS."),
        );
    }
    Ok(plan)
}

// ---------------------------------------------------------------------------------------------
// Schema description.

/// Schema path (`/m:a/b/m2:c`) of a RESTCONF path: list keys (`=…`) removed.
fn schema_path(relative: &str) -> String {
    relative
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| segment.split('=').next().unwrap_or(segment))
        .fold(String::new(), |mut path, segment| {
            path.push('/');
            path.push_str(segment);
            path
        })
}

fn kind_name(kind: nos_yang::schema::NodeKind) -> &'static str {
    use nos_yang::schema::NodeKind;
    match kind {
        NodeKind::Container { presence: true } => "presence-container",
        NodeKind::Container { presence: false } => "container",
        NodeKind::Leaf => "leaf",
        NodeKind::LeavesList => "leaf-list",
        NodeKind::List => "list",
        NodeKind::Choice => "choice",
        NodeKind::Case => "case",
        NodeKind::Anydata => "anydata",
        NodeKind::Anyxml => "anyxml",
        NodeKind::Rpc => "rpc",
        NodeKind::Action => "action",
        NodeKind::Notification => "notification",
        NodeKind::Entry => "input",
        NodeKind::Output => "output",
    }
}

fn type_name(kind: nos_yang::schema::TypeKind) -> &'static str {
    use nos_yang::schema::TypeKind;
    match kind {
        TypeKind::Int8 => "int8",
        TypeKind::Int16 => "int16",
        TypeKind::Int32 => "int32",
        TypeKind::Int64 => "int64",
        TypeKind::Uint8 => "uint8",
        TypeKind::Uint16 => "uint16",
        TypeKind::Uint32 => "uint32",
        TypeKind::Uint64 => "uint64",
        TypeKind::Decimal64 { .. } => "decimal64",
        TypeKind::Chain => "string",
        TypeKind::Boolean => "boolean",
        TypeKind::Enumeration => "enumeration",
        TypeKind::Bits => "bits",
        TypeKind::Binary => "binary",
        TypeKind::Leafref => "leafref",
        TypeKind::Identityref => "identityref",
        TypeKind::Empty => "empty",
        TypeKind::Union => "union",
        TypeKind::InstanceIdentifier => "instance-identifier",
    }
}

fn bound_text(bound: &nos_yang::schema::Bound) -> String {
    match bound {
        nos_yang::schema::Bound::Integer(n) => n.to_string(),
        nos_yang::schema::Bound::Decimal { mantissa, digits } => {
            let digits = u32::from(*digits);
            let scale = 10i128.pow(digits);
            let m = i128::from(*mantissa);
            let sign = if m < 0 { "-" } else { "" };
            let m = m.abs();
            format!(
                "{sign}{}.{:0width$}",
                m / scale,
                m % scale,
                width = digits as usize
            )
        }
    }
}

fn ranges_text(ranges: &[nos_yang::schema::Range]) -> Vec<String> {
    ranges
        .iter()
        .map(|r| format!("{}..{}", bound_text(&r.min), bound_text(&r.max)))
        .collect()
}

fn type_json(leaf: &nos_yang::schema::LeafType<'_>, depth: u8) -> Value {
    let mut ty = json!({ "base": type_name(leaf.kind()) });
    let Some(object) = ty.as_object_mut() else {
        return ty;
    };
    if let Some(typedef) = leaf.typedef_name() {
        object.insert("typedef".to_owned(), json!(typedef));
    }
    let ranges = ranges_text(&leaf.ranges());
    if !ranges.is_empty() {
        object.insert("range".to_owned(), json!(ranges));
    }
    let lengths = ranges_text(&leaf.lengths());
    if !lengths.is_empty() {
        object.insert("length".to_owned(), json!(lengths));
    }
    let patterns: Vec<Value> = leaf
        .patterns()
        .into_iter()
        .take(16)
        .map(|p| json!({ "pattern": bounded(&p.expression, 512), "invert": p.inverse }))
        .collect();
    if !patterns.is_empty() {
        object.insert("patterns".to_owned(), Value::Array(patterns));
    }
    let enums: Vec<String> = leaf
        .enumerations()
        .into_iter()
        .take(256)
        .map(|(name, _)| name)
        .collect();
    if !enums.is_empty() {
        object.insert("enum".to_owned(), json!(enums));
    }
    let bits: Vec<String> = leaf
        .bits()
        .into_iter()
        .take(256)
        .map(|(name, _)| name)
        .collect();
    if !bits.is_empty() {
        object.insert("bits".to_owned(), json!(bits));
    }
    if let Some(path) = leaf.leafref_path() {
        object.insert("leafref".to_owned(), json!(path));
    }
    if depth < 2 {
        let members: Vec<Value> = leaf
            .union_members()
            .iter()
            .take(16)
            .map(|m| type_json(m, depth + 1))
            .collect();
        if !members.is_empty() {
            object.insert("union".to_owned(), Value::Array(members));
        }
    }
    ty
}

fn node_json(node: &nos_yang::schema::NodeSchema<'_>, with_details: bool) -> Value {
    let mut value = json!({
        "name": format!("{}:{}", node.module(), node.name()),
        "kind": kind_name(node.kind()),
        "config": node.is_config(),
    });
    let Some(object) = value.as_object_mut() else {
        return value;
    };
    if node.mandatory() {
        object.insert("mandatory".to_owned(), json!(true));
    }
    let keys: Vec<&str> = node.keys().iter().map(|k| k.name()).collect();
    if !keys.is_empty() {
        object.insert("keys".to_owned(), json!(keys));
    }
    if let Some(leaf) = node.leaf_type() {
        object.insert("type".to_owned(), type_json(&leaf, 0));
    }
    if with_details {
        if let Some(description) = node.description() {
            object.insert(
                "description".to_owned(),
                json!(bounded(description, MAX_ITEM_TEXT)),
            );
        }
        let defaults = node.defaults();
        if !defaults.is_empty() {
            object.insert("defaults".to_owned(), json!(defaults));
        }
        if node.min_elements() > 0 {
            object.insert("min_elements".to_owned(), json!(node.min_elements()));
        }
        if let Some(max) = node.max_elements() {
            object.insert("max_elements".to_owned(), json!(max));
        }
    }
    value
}

async fn describe_schema(
    context: &ListenersContext,
    identity: &Identity,
    args: &Args<'_>,
) -> Result<Value, String> {
    args.only(&["path"])?;
    let path = data_path(args, false)?;
    let extraction =
        extract_device(&format!("/restconf/data/{path}")).map_err(|e| e.to_string())?;
    let (schema, local, device) = match extraction.device {
        Some((id, rest)) => {
            if !may_read_device(context, identity, &id) {
                return Err(format!("access denied to device {id}"));
            }
            let schema = context
                .core
                .schema_device(&id)
                .await
                .map_err(|e| e.to_string())?;
            (schema, rest, Some(id))
        }
        None => (context.core.schema_server(), path.clone(), None),
    };
    const MAX_CHILDREN: usize = 500;
    let local_path = schema_path(&local);
    if local_path.is_empty() {
        let roots = schema.roots();
        let total = roots.len();
        let nodes: Vec<Value> = roots
            .iter()
            .take(MAX_CHILDREN)
            .map(|n| node_json(n, false))
            .collect();
        return Ok(json!({
            "path": path,
            "device": device.as_ref().map(DeviceId::as_str),
            "children": nodes,
            "truncated": total > MAX_CHILDREN,
        }));
    }
    let node = schema
        .node(&local_path)
        .map_err(|_| format!("no schema node at {local_path}"))?;
    let children = node.children_data();
    let total = children.len();
    let mut value = node_json(&node, true);
    if let Some(object) = value.as_object_mut() {
        object.insert("path".to_owned(), json!(path));
        object.insert(
            "device".to_owned(),
            json!(device.as_ref().map(DeviceId::as_str)),
        );
        object.insert(
            "children".to_owned(),
            Value::Array(
                children
                    .iter()
                    .take(MAX_CHILDREN)
                    .map(|c| node_json(c, false))
                    .collect(),
            ),
        );
        object.insert("truncated".to_owned(), json!(total > MAX_CHILDREN));
    }
    Ok(value)
}

// ---------------------------------------------------------------------------------------------
// Schemas (JSON Schema 2020-12).

fn object_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn path_property(description: &str) -> Value {
    json!({ "type": "string", "maxLength": MAX_PATH_BYTES, "description": description })
}

fn input_list_devices() -> Value {
    object_schema(
        json!({
            "filter": { "type": "string", "maxLength": 64, "description": "Substring of the device name." },
            "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 },
        }),
        &[],
    )
}

fn input_get_data() -> Value {
    object_schema(
        json!({
            "path": path_property("RESTCONF data path relative to /restconf/data; empty for the whole datastore (prefer a narrower path)."),
            "content": { "type": "string", "enum": ["config", "nonconfig", "all"], "default": "config" },
            "depth": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Levels of the subtree to return." },
            "fields": { "type": "string", "maxLength": 1024, "description": "RESTCONF fields selector, e.g. interface(name;mtu)." },
            "with_defaults": { "type": "string", "enum": ["explicit", "trim", "report-all"] },
            "at_commit": { "type": "integer", "minimum": 1, "description": "Read the configuration as of this commit number." },
            "at_time": { "type": "string", "format": "date-time", "description": "Read the configuration as of this instant (RFC 3339)." },
        }),
        &[],
    )
}

fn input_list_commits() -> Value {
    object_schema(
        json!({
            "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 },
            "device": { "type": "string", "maxLength": 64, "description": "Only commits that touched this device." },
        }),
        &[],
    )
}

fn input_device() -> Value {
    object_schema(
        json!({ "device": { "type": "string", "minLength": 1, "maxLength": 64, "description": "Device name." } }),
        &["device"],
    )
}

fn input_list_alarms() -> Value {
    object_schema(
        json!({
            "device": { "type": "string", "maxLength": 64 },
            "active_only": { "type": "boolean", "default": true },
            "severity": { "type": "string", "enum": ["indeterminate", "warning", "minor", "major", "critical"], "description": "Minimum severity." },
            "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 },
        }),
        &[],
    )
}

fn input_describe_schema() -> Value {
    object_schema(
        json!({ "path": path_property("Schema or data path; empty for the top-level nodes.") }),
        &[],
    )
}

fn input_service() -> Value {
    object_schema(
        json!({
            "service_point": { "type": "string", "minLength": 1, "maxLength": 256, "description": "Service point name (service type)." },
            "key": { "type": "string", "minLength": 1, "maxLength": 1024, "description": "Instance key: `value` or `k1=v1,k2=v2`." },
        }),
        &["service_point", "key"],
    )
}

fn input_plan_change() -> Value {
    object_schema(
        json!({
            "operation": { "type": "string", "enum": ["merge", "replace", "delete"] },
            "path": path_property("RESTCONF data path of the node to change."),
            "value": { "type": "object", "description": "RFC 7951 JSON body (merge and replace only)." },
            "format": { "type": "string", "enum": ["native", "cli"], "default": "native", "description": "native: per-device payloads; cli: NOS diff text." },
        }),
        &["operation", "path"],
    )
}

fn output_list_devices() -> Value {
    json!({
        "type": "object",
        "properties": {
            "devices": { "type": "array", "items": { "type": "object", "properties": {
                "name": { "type": "string" },
                "address": { "type": ["string", "null"] },
                "port": { "type": ["integer", "null"] },
                "profile": { "type": ["string", "null"] },
                "sync": { "type": ["string", "null"] },
            }, "required": ["name"] } },
            "total": { "type": "integer" },
            "truncated": { "type": "boolean" },
        },
        "required": ["devices", "total", "truncated"],
    })
}

fn output_data() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": { "type": "string" },
            "data": { "type": "object" },
            "at_commit": { "type": "integer" },
            "at_time": { "type": "string" },
        },
        "required": ["path", "data"],
    })
}

fn output_list_commits() -> Value {
    json!({
        "type": "object",
        "properties": { "commits": { "type": "array", "items": { "type": "object", "properties": {
            "number": { "type": "integer" },
            "author": { "type": "string" },
            "time": { "type": "string" },
            "message": { "type": "string" },
            "devices": { "type": "array", "items": { "type": "string" } },
            "hidden_devices": { "type": "integer" },
        }, "required": ["number", "author", "time", "message", "devices"] } } },
        "required": ["commits"],
    })
}

fn output_text() -> Value {
    json!({
        "type": "object",
        "properties": {
            "subject": { "type": "string" },
            "succeeded": { "type": "boolean" },
            "text": { "type": "string" },
            "applied": { "type": "boolean" },
        },
        "required": ["subject", "succeeded", "text"],
    })
}

fn output_list_alarms() -> Value {
    json!({
        "type": "object",
        "properties": { "alarms": { "type": "array", "items": { "type": "object", "properties": {
            "device": { "type": "string" },
            "managed_object": { "type": "string" },
            "type": { "type": "string" },
            "specific_problem": { "type": "string" },
            "severity": { "type": "string" },
            "cleared": { "type": "boolean" },
            "last_change": { "type": "string" },
            "text": { "type": "string" },
        }, "required": ["device", "type", "severity", "cleared", "last_change"] } } },
        "required": ["alarms"],
    })
}

fn output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": { "type": "string" },
            "device": { "type": ["string", "null"] },
            "name": { "type": "string" },
            "kind": { "type": "string" },
            "config": { "type": "boolean" },
            "children": { "type": "array", "items": { "type": "object" } },
            "truncated": { "type": "boolean" },
        },
        "required": ["path", "children", "truncated"],
    })
}

fn output_plan() -> Value {
    json!({
        "type": "object",
        "properties": {
            "operation": { "type": "string" },
            "path": { "type": "string" },
            "applied": { "const": false },
            "has_changes": { "type": "boolean" },
            "format": { "type": "string" },
            "devices": { "type": "array", "items": { "type": "object", "properties": {
                "name": { "type": "string" }, "data": { "type": "string" } } } },
            "text": { "type": "string" },
            "next_step": { "type": "string" },
        },
        "required": ["operation", "path", "applied", "has_changes", "format"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The path arguments are bounded strings in the input schemas.
    // exigence: BRIEF-TEST-1
    #[test]
    fn path_arguments_are_bounded_strings() {
        let path = &input_get_data()["properties"]["path"];
        assert_eq!(path["type"], json!("string"));
        assert_eq!(path["maxLength"], json!(MAX_PATH_BYTES));
        assert!(path["description"].as_str().is_some_and(|d| !d.is_empty()));
    }

    // MCP 2026-07-28: deterministic order, mode-dependent
    // exigence: BRIEF-TEST-1
    #[test]
    fn list_depends_on_mode_and_is_stable() {
        let read = list_result(McpMode::Read, Era::Modern);
        let names: Vec<&str> = read["tools"]
            .as_array()
            .map(|t| t.iter().filter_map(|t| t["name"].as_str()).collect())
            .unwrap_or_default();
        assert_eq!(names.len(), 9);
        assert!(!names.iter().any(|n| n.starts_with("nos_plan_")));
        assert_eq!(read["ttlMs"], json!(LIST_TTL_MS));
        assert_eq!(read["cacheScope"], json!("private"));
        let propose = list_result(McpMode::Propose, Era::Modern);
        assert_eq!(propose["tools"].as_array().map(Vec::len), Some(11));
        assert_eq!(list_result(McpMode::Propose, Era::Modern), propose);
        assert_eq!(
            list_result(McpMode::Disabled, Era::Modern)["tools"],
            json!([])
        );
        let legacy = list_result(McpMode::Read, Era::Legacy("2025-03-26"));
        assert!(legacy.get("ttlMs").is_none());
        assert!(legacy["tools"][0].get("outputSchema").is_none());
    }

    // MCP 2026-07-28: every tool is read-only, closed input schema
    // exigence: BRIEF-TEST-1
    #[test]
    fn every_tool_is_read_only_with_closed_schema() {
        for tool in &TOOLS {
            let json = tool.to_json(Era::Modern);
            assert_eq!(
                json["annotations"]["readOnlyHint"],
                json!(true),
                "{}",
                tool.name
            );
            assert_eq!(json["annotations"]["destructiveHint"], json!(false));
            assert_eq!(json["inputSchema"]["type"], json!("object"));
            assert_eq!(json["inputSchema"]["additionalProperties"], json!(false));
            assert_eq!(json["outputSchema"]["type"], json!("object"));
            assert!(
                tool.name.len() <= 64
                    && tool
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_')
            );
            assert_eq!(find(tool.name).map(|t| t.name), Some(tool.name));
        }
        assert!(find("nos_apply").is_none());
    }

    // path cannot smuggle query parameters (dry-run is forced)
    // exigence: BRIEF-TEST-1
    #[test]
    fn path_argument_is_sanitized() {
        let check = |v: Value, required: bool| data_path(&Args(&v), required);
        assert_eq!(
            check(json!({"path": "/restconf/data/a:b/c=x%2Fy/"}), true),
            Ok("a:b/c=x%2Fy".to_owned())
        );
        assert!(check(json!({"path": "a:b?dry-run=none"}), true).is_err());
        assert!(check(json!({"path": "a:b#x"}), true).is_err());
        assert!(check(json!({"path": "a:b/../c"}), true).is_err());
        assert!(check(json!({"path": "a b"}), true).is_err());
        assert!(check(json!({"path": ""}), true).is_err());
        assert_eq!(check(json!({}), false), Ok(String::new()));
    }

    #[test]
    fn argument_validation() {
        let v = json!({"limit": 0, "x": 1, "flag": "yes", "mode": "bad"});
        let args = Args(&v);
        assert!(args.only(&["limit"]).is_err());
        assert!(args.integer("limit", 1, 10).is_err());
        assert!(args.boolean("flag").is_err());
        assert!(args.choice("mode", &["good"]).is_err());
        assert_eq!(args.integer("absent", 1, 10), Ok(None));
        let v = json!({"device": ""});
        assert!(Args(&v).device("device").is_err());
    }

    #[test]
    fn helpers() {
        assert_eq!(schema_path("a:b/c=1,2/m:d"), "/a:b/c/m:d");
        assert_eq!(schema_path(""), "");
        assert_eq!(bounded("a\u{1b}b\nc", 10), "ab\nc");
        assert!(bounded(&"é".repeat(10), 5).ends_with("[truncated]"));
        assert_eq!(
            bound_text(&nos_yang::schema::Bound::Decimal {
                mantissa: -1205,
                digits: 2
            }),
            "-12.05"
        );
        let error = restconf_error(
            400,
            br#"{"ietf-restconf:errors":{"error":[{"error-tag":"invalid-value","error-message":"bad mtu"}]}}"#,
        );
        assert_eq!(
            error,
            "NOS refused the request (400): invalid-value: bad mtu"
        );
        assert_eq!(
            restconf_error(404, b""),
            "NOS refused the request (404): no data at this path"
        );
        let outcome = ToolOutcome::success(json!({"a": 1})).into_json();
        assert_eq!(outcome["isError"], json!(false));
        assert_eq!(outcome["structuredContent"], json!({"a": 1}));
        assert_eq!(outcome["content"][0]["text"], json!("{\"a\":1}"));
    }
}
