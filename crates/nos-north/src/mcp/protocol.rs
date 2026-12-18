//! JSON-RPC envelope, protocol versions and Streamable HTTP header rules of the MCP endpoint.
//!
//! The server is **dual-era** (MCP `2026-07-28` "Versioning and Compatibility"): a request with
//! the modern per-request `_meta` is served statelessly under `2026-07-28`; an `initialize`
//! request selects a legacy revision (`2025-11-25`, `2025-06-18`, `2025-03-26`) without any
//! session identifier (sessions are optional in those revisions).

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

/// The modern protocol revision.
pub const MODERN_VERSION: &str = "2026-07-28";

/// Legacy revisions served after an `initialize` handshake, newest first.
pub const LEGACY_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];

/// Every supported revision, newest first (`server/discover`, `UnsupportedProtocolVersion`).
pub const SUPPORTED_VERSIONS: [&str; 4] =
    [MODERN_VERSION, "2025-11-25", "2025-06-18", "2025-03-26"];

/// JSON-RPC: invalid JSON.
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC: not a valid request object.
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC: unknown method.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC: invalid parameters (also: missing required `_meta` fields).
pub const INVALID_PARAMS: i64 = -32602;
/// JSON-RPC: internal error.
pub const INTERNAL_ERROR: i64 = -32603;
/// MCP: HTTP headers missing or not matching the body.
pub const HEADER_MISMATCH: i64 = -32020;
/// MCP: requested protocol version not supported.
pub const UNSUPPORTED_VERSION: i64 = -32022;
/// NOS (application range): request refused by the rate or concurrency limit.
pub const THROTTLED: i64 = -31000;
/// NOS (application range): the token lacks the scope required by the operation.
pub const INSUFFICIENT_SCOPE: i64 = -31001;

const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// A JSON-RPC error object.
#[derive(Debug, Clone, PartialEq)]
pub struct McpError {
    /// Code.
    pub code: i64,
    /// Message (never contains a secret).
    pub message: String,
    /// Optional `data` member.
    pub data: Option<Value>,
}

impl McpError {
    fn new(code: i64, message: &str) -> McpError {
        McpError {
            code,
            message: message.to_owned(),
            data: None,
        }
    }

    /// `-32600`.
    pub fn invalid_request(message: &str) -> McpError {
        McpError::new(INVALID_REQUEST, message)
    }

    /// `-32602`.
    pub fn invalid_params(message: &str) -> McpError {
        McpError::new(INVALID_PARAMS, message)
    }

    /// `-32601`, naming the method.
    pub fn method_not_found(method: &str) -> McpError {
        let shown: String = method.chars().take(128).collect();
        McpError::new(METHOD_NOT_FOUND, &format!("Method not found: {shown}"))
    }

    /// `-32020`.
    pub fn header_mismatch(message: &str) -> McpError {
        McpError::new(HEADER_MISMATCH, &format!("Header mismatch: {message}"))
    }

    /// `-32022` with the supported list and the requested version.
    pub fn unsupported_version(requested: &str) -> McpError {
        let shown: String = requested.chars().take(64).collect();
        McpError {
            code: UNSUPPORTED_VERSION,
            message: "Unsupported protocol version".to_owned(),
            data: Some(json!({ "supported": SUPPORTED_VERSIONS, "requested": shown })),
        }
    }

    fn to_json(&self) -> Value {
        let mut error = json!({ "code": self.code, "message": self.message });
        if let (Some(data), Some(object)) = (&self.data, error.as_object_mut()) {
            object.insert("data".to_owned(), data.clone());
        }
        error
    }
}

/// Which revision serves a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    /// `2026-07-28`: stateless, per-request `_meta`, `resultType`.
    Modern,
    /// An `initialize`-based revision.
    Legacy(&'static str),
}

/// A decoded JSON-RPC message (request or notification).
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// `None` for a notification.
    pub id: Option<Value>,
    /// Method name.
    pub method: String,
    /// `params` (an object, or `Null` when absent).
    pub params: Value,
}

/// A request accepted for dispatch.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcRequest {
    /// Request identifier (string or integer).
    pub id: Value,
    /// Method name.
    pub method: String,
    /// Parameters (object or `Null`).
    pub params: Value,
    /// Serving revision.
    pub era: Era,
}

/// Decodes one JSON-RPC request or notification. Batches, responses and malformed envelopes
/// are refused.
///
/// # Errors
///
/// `-32700` for invalid JSON, `-32600` otherwise.
pub fn parse_message(body: &[u8]) -> Result<Message, McpError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| McpError::new(PARSE_ERROR, "Parse error: invalid JSON"))?;
    let Value::Object(mut object) = value else {
        return Err(McpError::invalid_request(
            "the body must be a single JSON-RPC request object (no batch)",
        ));
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(McpError::invalid_request("jsonrpc must be \"2.0\""));
    }
    if object.contains_key("result") || object.contains_key("error") {
        return Err(McpError::invalid_request(
            "JSON-RPC responses are not accepted by this endpoint",
        ));
    }
    let Some(Value::String(method)) = object.remove("method") else {
        return Err(McpError::invalid_request("method must be a string"));
    };
    if method.is_empty() || method.len() > 128 {
        return Err(McpError::invalid_request("method must be 1 to 128 bytes"));
    }
    let id = match object.remove("id") {
        None => None,
        Some(Value::String(text)) if text.len() <= 256 => Some(Value::String(text)),
        Some(Value::Number(number)) if number.is_i64() || number.is_u64() => {
            Some(Value::Number(number))
        }
        Some(_) => {
            return Err(McpError::invalid_request(
                "id must be a string (at most 256 bytes) or an integer",
            ));
        }
    };
    let params = match object.remove("params") {
        None | Some(Value::Null) => Value::Null,
        Some(Value::Object(params)) => Value::Object(params),
        Some(_) => return Err(McpError::invalid_request("params must be an object")),
    };
    Ok(Message { id, method, params })
}

/// Checks `Content-Type` (`application/json`, `415` otherwise) and `Accept` (must admit
/// `application/json` when present, `406` otherwise).
///
/// # Errors
///
/// The HTTP status of the refusal.
pub fn check_media_types(headers: &HeaderMap) -> Result<(), StatusCode> {
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if essence != "application/json" {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if let Some(accept) = headers.get("accept") {
        let accept = accept.to_str().unwrap_or_default().to_ascii_lowercase();
        let admits_json = accept.split(',').any(|item| {
            let media = item.split(';').next().unwrap_or_default().trim();
            matches!(media, "application/json" | "application/*" | "*/*")
        });
        if !admits_json {
            return Err(StatusCode::NOT_ACCEPTABLE);
        }
    }
    Ok(())
}

fn header<'h>(headers: &'h HeaderMap, name: &str) -> Result<Option<&'h str>, McpError> {
    match headers.get(name) {
        None => Ok(None),
        Some(value) => value
            .to_str()
            .map(Some)
            .map_err(|_| McpError::header_mismatch(&format!("{name} is not visible ASCII"))),
    }
}

/// Decodes a header value that may use the `=?base64?…?=` sentinel (Streamable HTTP "Value
/// Encoding"). `None` if the sentinel content is not valid base64 of UTF-8.
pub fn decode_header_value(raw: &str) -> Option<String> {
    match raw
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    {
        Some(encoded) => String::from_utf8(decode_base64(encoded)?).ok(),
        None => Some(raw.to_owned()),
    }
}

/// Standard base64 (RFC 4648 §4) with optional padding; `None` on any invalid character.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let trimmed = text.trim_end_matches('=');
    if text.len() - trimmed.len() > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    let mut accumulator: u32 = 0;
    let mut bits = 0u32;
    for byte in trimmed.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    if trimmed.len() % 4 == 1 {
        return None;
    }
    Some(out)
}

/// Chooses the serving revision and applies the header rules of that revision.
///
/// - `initialize`: legacy handshake (version negotiated from `params.protocolVersion`).
/// - `MCP-Protocol-Version: 2026-07-28`: modern rules (`Mcp-Method`, `Mcp-Name`, `_meta`).
/// - a legacy header value, or no header and no modern `_meta`: legacy.
///
/// # Errors
///
/// HTTP status and JSON-RPC error: `400` with `-32020`, `-32022` or `-32602`.
pub fn negotiate(headers: &HeaderMap, message: &Message) -> Result<Era, (StatusCode, McpError)> {
    let bad = |error: McpError| (StatusCode::BAD_REQUEST, error);
    let version_header = header(headers, "mcp-protocol-version").map_err(bad)?;
    if message.method == "initialize" {
        let requested = message
            .params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let version = LEGACY_VERSIONS
            .iter()
            .find(|v| **v == requested)
            .copied()
            .unwrap_or(LEGACY_VERSIONS[0]);
        return Ok(Era::Legacy(version));
    }
    let meta = message.params.get("_meta").and_then(Value::as_object);
    let meta_version = meta
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .and_then(Value::as_str);
    let Some(version) = version_header else {
        if meta_version.is_some() {
            return Err(bad(McpError::header_mismatch(
                "the MCP-Protocol-Version header is required",
            )));
        }
        // Clients older than 2025-06-18 do not send the header (Streamable HTTP §Protocol
        // Version Header): they are served as 2025-03-26.
        return Ok(Era::Legacy("2025-03-26"));
    };
    if let Some(legacy) = LEGACY_VERSIONS.iter().find(|v| **v == version) {
        return Ok(Era::Legacy(legacy));
    }
    if version != MODERN_VERSION {
        return Err(bad(McpError::unsupported_version(version)));
    }
    // Modern revision: headers mirror the body (Streamable HTTP "Server Validation").
    if meta_version != Some(version) {
        if meta_version.is_none() {
            return Err(bad(McpError::invalid_params(
                "_meta.io.modelcontextprotocol/protocolVersion is required",
            )));
        }
        return Err(bad(McpError::header_mismatch(
            "MCP-Protocol-Version does not match _meta protocolVersion",
        )));
    }
    if !meta
        .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
        .is_some_and(Value::is_object)
    {
        return Err(bad(McpError::invalid_params(
            "_meta.io.modelcontextprotocol/clientCapabilities is required",
        )));
    }
    match header(headers, "mcp-method").map_err(bad)? {
        None => return Err(bad(McpError::header_mismatch("Mcp-Method is required"))),
        Some(method) if method != message.method => {
            return Err(bad(McpError::header_mismatch(
                "Mcp-Method does not match the body method",
            )));
        }
        Some(_) => {}
    }
    let name_source = match message.method.as_str() {
        "tools/call" | "prompts/get" => message.params.get("name"),
        "resources/read" => message.params.get("uri"),
        _ => None,
    };
    if let Some(expected) = name_source {
        let Some(raw) = header(headers, "mcp-name").map_err(bad)? else {
            return Err(bad(McpError::header_mismatch("Mcp-Name is required")));
        };
        let decoded = decode_header_value(raw).ok_or_else(|| {
            bad(McpError::header_mismatch(
                "Mcp-Name has an invalid encoding",
            ))
        })?;
        if expected.as_str() != Some(decoded.as_str()) {
            return Err(bad(McpError::header_mismatch(
                "Mcp-Name does not match the body name",
            )));
        }
    }
    Ok(Era::Modern)
}

/// `name` and `arguments` of a `tools/call` request.
///
/// # Errors
///
/// `-32602` when `name` is missing or `arguments` is not an object.
pub fn call_params(params: &Value) -> Result<(String, Value), McpError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty() && name.len() <= 128)
        .ok_or_else(|| McpError::invalid_params("tools/call requires a tool name"))?;
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(Value::Object(arguments)) => Value::Object(arguments.clone()),
        Some(_) => return Err(McpError::invalid_params("arguments must be an object")),
    };
    Ok((name.to_owned(), arguments))
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
        ],
        body.to_string(),
    )
        .into_response()
}

/// Successful response. Modern era: adds `resultType: "complete"` and the server identity in
/// `_meta` (kept if the result already has a `_meta`).
pub fn result_response(id: &Value, era: Era, mut result: Value) -> Response {
    if era == Era::Modern
        && let Some(object) = result.as_object_mut()
    {
        object.insert("resultType".to_owned(), json!("complete"));
        let meta = object
            .entry("_meta".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(meta) = meta.as_object_mut() {
            meta.entry(META_SERVER_INFO.to_owned())
                .or_insert_with(super::server_info);
        }
    }
    json_response(
        StatusCode::OK,
        &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    )
}

/// Error response with `status`; the `id` is omitted when it could not be read.
pub fn error_response(status: StatusCode, id: Option<&Value>, error: &McpError) -> Response {
    let mut body = json!({ "jsonrpc": "2.0", "error": error.to_json() });
    if let (Some(id), Some(object)) = (id, body.as_object_mut()) {
        object.insert("id".to_owned(), id.clone());
    }
    json_response(status, &body)
}

/// `429 Too Many Requests` with `Retry-After` (seconds) and a JSON-RPC error.
pub fn throttled(id: &Value, retry_after_s: u64, message: &str) -> Response {
    let mut response = error_response(
        StatusCode::TOO_MANY_REQUESTS,
        Some(id),
        &McpError::new(THROTTLED, message),
    );
    if let Ok(value) = axum::http::HeaderValue::from_str(&retry_after_s.max(1).to_string()) {
        response.headers_mut().insert("retry-after", value);
    }
    response
}

/// `-32603` (used when a task fails unexpectedly).
pub fn internal_error() -> McpError {
    McpError::new(INTERNAL_ERROR, "Internal error")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            if let Ok(value) = HeaderValue::from_str(value) {
                map.insert(*name, value);
            }
        }
        map
    }

    fn modern_call(name: &str) -> Message {
        Message {
            id: Some(json!(1)),
            method: "tools/call".to_owned(),
            params: json!({
                "name": name,
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }),
        }
    }

    // MCP 2026-07-28: request shape (no batch, id not null)
    // exigence: BRIEF-TEST-1
    #[test]
    fn parse_message_refuses_batches_null_ids_and_responses() {
        assert_eq!(
            parse_message(b"[1]").map_err(|e| e.code),
            Err(INVALID_REQUEST)
        );
        assert_eq!(parse_message(b"{").map_err(|e| e.code), Err(PARSE_ERROR));
        assert!(parse_message(br#"{"jsonrpc":"2.0","id":null,"method":"x"}"#).is_err());
        assert!(parse_message(br#"{"jsonrpc":"2.0","id":1.5,"method":"x"}"#).is_err());
        assert!(parse_message(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#).is_err());
        assert!(parse_message(br#"{"jsonrpc":"1.0","id":1,"method":"x"}"#).is_err());
        assert!(parse_message(br#"{"jsonrpc":"2.0","id":1,"method":"x","params":[]}"#).is_err());
        let notification = parse_message(br#"{"jsonrpc":"2.0","method":"notifications/x"}"#);
        assert_eq!(notification.map(|m| m.id), Ok(None));
        let request = parse_message(br#"{"jsonrpc":"2.0","id":"a","method":"tools/list"}"#);
        assert_eq!(request.map(|m| m.method), Ok("tools/list".to_owned()));
    }

    // MCP 2026-07-28: headers mirror the body
    // exigence: BRIEF-TEST-1
    #[test]
    fn modern_headers_must_mirror_the_body() {
        let ok = headers(&[
            ("mcp-protocol-version", MODERN_VERSION),
            ("mcp-method", "tools/call"),
            ("mcp-name", "nos_list_devices"),
        ]);
        assert_eq!(
            negotiate(&ok, &modern_call("nos_list_devices")),
            Ok(Era::Modern)
        );
        let encoded = headers(&[
            ("mcp-protocol-version", MODERN_VERSION),
            ("mcp-method", "tools/call"),
            ("mcp-name", "=?base64?bm9zX2xpc3RfZGV2aWNlcw==?="),
        ]);
        assert_eq!(
            negotiate(&encoded, &modern_call("nos_list_devices")),
            Ok(Era::Modern)
        );
        let wrong_name = headers(&[
            ("mcp-protocol-version", MODERN_VERSION),
            ("mcp-method", "tools/call"),
            ("mcp-name", "other"),
        ]);
        let refused = negotiate(&wrong_name, &modern_call("nos_list_devices"));
        assert_eq!(
            refused.map_err(|(s, e)| (s, e.code)),
            Err((StatusCode::BAD_REQUEST, HEADER_MISMATCH))
        );
        let no_method = headers(&[
            ("mcp-protocol-version", MODERN_VERSION),
            ("mcp-name", "nos_list_devices"),
        ]);
        assert!(negotiate(&no_method, &modern_call("nos_list_devices")).is_err());
        let no_name = headers(&[
            ("mcp-protocol-version", MODERN_VERSION),
            ("mcp-method", "tools/call"),
        ]);
        assert!(negotiate(&no_name, &modern_call("nos_list_devices")).is_err());
    }

    // MCP 2026-07-28: unsupported version lists the supported ones
    // exigence: BRIEF-TEST-1
    #[test]
    fn unsupported_and_mismatched_versions_are_refused() {
        let message = modern_call("x");
        let future = headers(&[("mcp-protocol-version", "2099-01-01")]);
        let Err((status, error)) = negotiate(&future, &message) else {
            panic!("future version must be refused");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error.code, UNSUPPORTED_VERSION);
        assert_eq!(
            error.data.as_ref().and_then(|d| d.get("requested")),
            Some(&json!("2099-01-01"))
        );
        // `_meta` says modern, header missing: mismatch.
        assert_eq!(
            negotiate(&HeaderMap::new(), &message).map_err(|(_, e)| e.code),
            Err(HEADER_MISMATCH)
        );
        // Modern header without `_meta`: invalid params.
        let bare = Message {
            id: Some(json!(1)),
            method: "tools/list".to_owned(),
            params: Value::Null,
        };
        let modern = headers(&[
            ("mcp-protocol-version", MODERN_VERSION),
            ("mcp-method", "tools/list"),
        ]);
        assert_eq!(
            negotiate(&modern, &bare).map_err(|(_, e)| e.code),
            Err(INVALID_PARAMS)
        );
    }

    // MCP 2026-07-28: dual-era server answers initialize
    // exigence: BRIEF-TEST-1
    #[test]
    fn legacy_clients_are_served_without_session() {
        let initialize = Message {
            id: Some(json!(0)),
            method: "initialize".to_owned(),
            params: json!({ "protocolVersion": "2025-06-18" }),
        };
        assert_eq!(
            negotiate(&HeaderMap::new(), &initialize),
            Ok(Era::Legacy("2025-06-18"))
        );
        let unknown = Message {
            params: json!({ "protocolVersion": "2024-01-01" }),
            ..initialize
        };
        assert_eq!(
            negotiate(&HeaderMap::new(), &unknown),
            Ok(Era::Legacy("2025-11-25"))
        );
        let list = Message {
            id: Some(json!(2)),
            method: "tools/list".to_owned(),
            params: Value::Null,
        };
        assert_eq!(
            negotiate(&headers(&[("mcp-protocol-version", "2025-11-25")]), &list),
            Ok(Era::Legacy("2025-11-25"))
        );
        assert_eq!(
            negotiate(&HeaderMap::new(), &list),
            Ok(Era::Legacy("2025-03-26"))
        );
    }

    #[test]
    fn base64_sentinel_decoding() {
        assert_eq!(
            decode_header_value("=?base64?SGVsbG8sIOS4lueVjA==?="),
            Some("Hello, 世界".to_owned())
        );
        assert_eq!(decode_header_value("plain"), Some("plain".to_owned()));
        assert_eq!(decode_header_value("=?base64?***?="), None);
        assert_eq!(decode_base64("QQ"), Some(b"A".to_vec()));
        assert_eq!(decode_base64("Q"), None);
        // The two symbols of the standard alphabet: "Pz8/" is "???" and "Pj4+" is ">>>".
        assert_eq!(
            decode_header_value("=?base64?Pz8/?="),
            Some("???".to_owned())
        );
        assert_eq!(
            decode_header_value("=?base64?Pj4+?="),
            Some(">>>".to_owned())
        );
    }

    // JSON-RPC 2.0 error codes are the negative reserved values.
    // exigence: BRIEF-TEST-1
    #[test]
    fn internal_error_uses_the_reserved_code() {
        let e = internal_error();
        assert_eq!(e.code, -32603);
        assert_eq!(e.message, "Internal error");
        assert_eq!(e.data, None);
    }

    #[test]
    fn media_types() {
        let ok = headers(&[
            ("content-type", "application/json; charset=utf-8"),
            ("accept", "application/json, text/event-stream"),
        ]);
        assert!(check_media_types(&ok).is_ok());
        let sse_only = headers(&[
            ("content-type", "application/json"),
            ("accept", "text/event-stream"),
        ]);
        assert_eq!(
            check_media_types(&sse_only).err(),
            Some(StatusCode::NOT_ACCEPTABLE)
        );
        let text = headers(&[("content-type", "text/plain")]);
        assert_eq!(
            check_media_types(&text).err(),
            Some(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        );
    }

    #[test]
    fn call_params_requires_name_and_object_arguments() {
        assert!(call_params(&json!({})).is_err());
        assert!(call_params(&json!({ "name": "x", "arguments": [] })).is_err());
        assert_eq!(
            call_params(&json!({ "name": "x" })).map(|(n, a)| (n, a.is_object())),
            Ok(("x".to_owned(), true))
        );
    }
}
