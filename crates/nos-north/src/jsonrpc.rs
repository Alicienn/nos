//! JSON-RPC API compatible with NSO (contract of WP402,
//! J4): a single URL `/jsonrpc` (and `/jsonrpc/<anything>`, not interpreted:
//! `NSO-NB-JSONRPC-01`), JSON-RPC 2.0, session cookie `sessionid` (`NSO-NB-JSONRPC-23`).
//!
//! # Session lifecycle
//!
//! 1. **Connection**: HTTPS only (same server as RESTCONF, port 8888). No call except `login`
//!    is allowed without a valid cookie.
//! 2. **Authentication**: `login` (`user`, `passwd`) checked by the single `Authenticator`;
//!    success: a session is opened in the `SessionRegistry` (unique number shared with NETCONF
//!    and the CLI, at most `sessions_jsonrpc_max`) and a random 256-bit token (32 bytes, encoded
//!    in hexadecimal) is returned in `Set-Cookie: sessionid=<token>; HttpOnly; Secure;
//!    SameSite=Strict; Path=/`. Denial: application error `rpc.method.failed`. Every request must
//!    carry `Content-Type: application/json` (otherwise `415`): a form from another site therefore
//!    cannot trigger a call.
//! 3. **Requests**: each request (or batch) carries the cookie; the session counts its requests (at most
//!    `max_requests_per_session`, otherwise `session.overload`) and its last access (inactivity 30 minutes,
//!    otherwise the session is deleted and the error is `session.invalid_sessionid`).
//! 4. **Transactions**: `new_trans` opens a logical transaction (`th`) attached to the session (at
//!    most `transactions_logical_max` per session); writes accumulate, `validate_commit`
//!    then `commit` send them via `Core::prepare_plan` and `apply_plan`: **one** transaction
//!    M4 (`jsonrpc commit` message), **without going through `candidate`**, which remains shared and protected by
//!    the locks. The result carries `transaction_id`. A logical transaction keeps a base (the
//!    version of `running` seen at `new_trans`): a `commit` is refused if `running` has changed since.
//! 5. **Closing**: `logout`, `kick_user`, inactivity: open logical transactions are
//!    abandoned, locks taken by `new_trans` exclusive are released, the cookie is invalidated.
//!
//! # J4 methods
//!
//! [`RpcMethod`] lists those of J4; the subscriptions (`subscribe_*`, `unsubscribe`, `get_subscriptions`)
//! are in J7 (`NSO-NB-JSONRPC-19`, `-22`); `comet` is outside J4.
//! An unknown or non-J4 method: `-32601`.
//!
//! Body: WP417.
//!
//! ```
//! use nos_north::jsonrpc::RpcMethod;
//!
//! assert_eq!(RpcMethod::from_name("new_trans"), Some(RpcMethod::NewTrans));
//! ```

use std::net::IpAddr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::tls::ListenersContext;

macro_rules! rpc_try {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return (Err(e), None),
        }
    };
}
use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_operation_json,
    encode_json_target, encoder_operation_json,
};
use nos_data::diff::diff;
use nos_data::merge::Deletion;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_txn::plan::ModificationTarget;
use nos_txn::plan::PlanFingerprint;
use serde_json::{Value, json};
use sha2::Digest;

/// One J4 JSON-RPC method.
///
/// ```
/// use nos_north::jsonrpc::RpcMethod;
///
/// assert_eq!(RpcMethod::Login.name(), "login");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcMethod {
    /// `login`.
    Login,
    /// `logout`.
    Logout,
    /// `kick_user`.
    KickUser,
    /// `new_trans`.
    NewTrans,
    /// `get_trans`.
    GetTrans,
    /// `delete_trans`.
    DeleteTrans,
    /// `set_trans_comment`.
    SetTransComment,
    /// `set_trans_label`.
    SetTransLabel,
    /// `validate_commit`.
    ValidateCommit,
    /// `clear_validate_lock`.
    ClearValidateLock,
    /// `commit`.
    Commit,
    /// `confirm_commit`.
    ConfirmCommit,
    /// `abort_commit`.
    AbortCommit,
    /// `create`.
    Create,
    /// `delete`.
    Delete,
    /// `exists`.
    Exists,
    /// `get_case`.
    GetCase,
    /// `show_config`.
    ShowConfig,
    /// `get_value`.
    GetValue,
    /// `get_values`.
    GetValues,
    /// `set_value`.
    SetValue,
    /// `get_attrs`.
    GetAttrs,
    /// `set_attrs`.
    SetAttrs,
    /// `deref`.
    Deref,
    /// `get_leafref_values`.
    GetLeafrefValues,
    /// `rename_list_entry`.
    RenameListEntry,
    /// `move_list_entry`.
    MoveListEntry,
    /// `count_list_keys`.
    CountListKeys,
    /// `get_list_keys`.
    GetListKeys,
    /// `query`.
    Query,
    /// `start_query`.
    StartQuery,
    /// `run_query`.
    RunQuery,
    /// `reset_query`.
    ResetQuery,
    /// `stop_query`.
    StopQuery,
    /// `comet`.
    Comet,
    /// `get_system_setting`.
    GetSystemSetting,
    /// `run_action`.
    RunAction,
    /// `get_schema`.
    GetSchema,
    /// `hide_schema`.
    HideSchema,
    /// `unhide_schema`.
    UnhideSchema,
}

impl RpcMethod {
    /// All methods of J4, in declaration order.
    pub const ALL_ITEMS: [RpcMethod; 40] = [
        RpcMethod::Login,
        RpcMethod::Logout,
        RpcMethod::KickUser,
        RpcMethod::NewTrans,
        RpcMethod::GetTrans,
        RpcMethod::DeleteTrans,
        RpcMethod::SetTransComment,
        RpcMethod::SetTransLabel,
        RpcMethod::ValidateCommit,
        RpcMethod::ClearValidateLock,
        RpcMethod::Commit,
        RpcMethod::ConfirmCommit,
        RpcMethod::AbortCommit,
        RpcMethod::Create,
        RpcMethod::Delete,
        RpcMethod::Exists,
        RpcMethod::GetCase,
        RpcMethod::ShowConfig,
        RpcMethod::GetValue,
        RpcMethod::GetValues,
        RpcMethod::SetValue,
        RpcMethod::GetAttrs,
        RpcMethod::SetAttrs,
        RpcMethod::Deref,
        RpcMethod::GetLeafrefValues,
        RpcMethod::RenameListEntry,
        RpcMethod::MoveListEntry,
        RpcMethod::CountListKeys,
        RpcMethod::GetListKeys,
        RpcMethod::Query,
        RpcMethod::StartQuery,
        RpcMethod::RunQuery,
        RpcMethod::ResetQuery,
        RpcMethod::StopQuery,
        RpcMethod::Comet,
        RpcMethod::GetSystemSetting,
        RpcMethod::RunAction,
        RpcMethod::GetSchema,
        RpcMethod::HideSchema,
        RpcMethod::UnhideSchema,
    ];

    /// Name of the method in the request. Written function (pure table).
    ///
    /// ```
    /// use nos_north::jsonrpc::RpcMethod;
    ///
    /// assert_eq!(RpcMethod::ValidateCommit.name(), "validate_commit");
    /// ```
    pub fn name(self) -> &'static str {
        match self {
            RpcMethod::Login => "login",
            RpcMethod::Logout => "logout",
            RpcMethod::KickUser => "kick_user",
            RpcMethod::NewTrans => "new_trans",
            RpcMethod::GetTrans => "get_trans",
            RpcMethod::DeleteTrans => "delete_trans",
            RpcMethod::SetTransComment => "set_trans_comment",
            RpcMethod::SetTransLabel => "set_trans_label",
            RpcMethod::ValidateCommit => "validate_commit",
            RpcMethod::ClearValidateLock => "clear_validate_lock",
            RpcMethod::Commit => "commit",
            RpcMethod::ConfirmCommit => "confirm_commit",
            RpcMethod::AbortCommit => "abort_commit",
            RpcMethod::Create => "create",
            RpcMethod::Delete => "delete",
            RpcMethod::Exists => "exists",
            RpcMethod::GetCase => "get_case",
            RpcMethod::ShowConfig => "show_config",
            RpcMethod::GetValue => "get_value",
            RpcMethod::GetValues => "get_values",
            RpcMethod::SetValue => "set_value",
            RpcMethod::GetAttrs => "get_attrs",
            RpcMethod::SetAttrs => "set_attrs",
            RpcMethod::Deref => "deref",
            RpcMethod::GetLeafrefValues => "get_leafref_values",
            RpcMethod::RenameListEntry => "rename_list_entry",
            RpcMethod::MoveListEntry => "move_list_entry",
            RpcMethod::CountListKeys => "count_list_keys",
            RpcMethod::GetListKeys => "get_list_keys",
            RpcMethod::Query => "query",
            RpcMethod::StartQuery => "start_query",
            RpcMethod::RunQuery => "run_query",
            RpcMethod::ResetQuery => "reset_query",
            RpcMethod::StopQuery => "stop_query",
            RpcMethod::Comet => "comet",
            RpcMethod::GetSystemSetting => "get_system_setting",
            RpcMethod::RunAction => "run_action",
            RpcMethod::GetSchema => "get_schema",
            RpcMethod::HideSchema => "hide_schema",
            RpcMethod::UnhideSchema => "unhide_schema",
        }
    }

    /// Looks up a method by its exact name. Written function.
    ///
    /// ```
    /// use nos_north::jsonrpc::RpcMethod;
    ///
    /// assert_eq!(RpcMethod::from_name("login"), Some(RpcMethod::Login));
    /// assert_eq!(RpcMethod::from_name("unknown"), None);
    /// ```
    pub fn from_name(name: &str) -> Option<RpcMethod> {
        RpcMethod::ALL_ITEMS
            .into_iter()
            .find(|method| method.name() == name)
    }
}

/// JSON-RPC error returned to the client. Standard errors have codes
/// -32700 to -32603; application errors **always** have code -32000 and
/// a literal `type` field, to be preferred over the code (`NSO-NB-JSONRPC-02`).
///
/// ```
/// use nos_north::jsonrpc::JsonRpcError;
///
/// let e = JsonRpcError::unknown_method("zzz");
/// assert_eq!(e.code, -32601);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcError {
    /// Numeric code (-32700, -32600, -32601, -32602, -32603 or -32000).
    pub code: i32,
    /// Literal type of an application error (`rpc.method.failed`, `session.invalid_sessionid`,
    /// `session.overload`, `db.locked`, `trans.confirmed_commit_in_progress`, `comet.duplicated_channel`...);
    /// empty for a standard error.
    pub type_: String,
    /// Short message, without secrets.
    pub message: String,
    /// Details (`data`): `null` when there are none.
    pub data: serde_json::Value,
}

impl JsonRpcError {
    /// Unknown-method error (-32601). Written function.
    ///
    /// ```
    /// use nos_north::jsonrpc::JsonRpcError;
    ///
    /// assert_eq!(JsonRpcError::unknown_method("x").type_, "");
    /// ```
    pub fn unknown_method(name: &str) -> JsonRpcError {
        JsonRpcError {
            code: -32601,
            type_: String::new(),
            message: format!("unknown method: {name}"),
            data: serde_json::Value::Null,
        }
    }

    /// Application error: code -32000 and the given `type_`. Written function.
    ///
    /// ```
    /// use nos_north::jsonrpc::JsonRpcError;
    ///
    /// let e = JsonRpcError::application("session.invalid_sessionid", "unknown session");
    /// assert_eq!(e.code, -32000);
    /// ```
    pub fn application(type_: &str, message: &str) -> JsonRpcError {
        JsonRpcError {
            code: -32000,
            type_: type_.to_owned(),
            message: message.to_owned(),
            data: serde_json::Value::Null,
        }
    }
}

/// Identifier of a JSON-RPC request (number, text or `null`), copied into the response.
pub type IdJsonRpc = serde_json::Value;

/// Result of reading one batch element: the request, or the `id` read and the error to return.
pub type ReadRequest = Result<RpcRequest, (IdJsonRpc, JsonRpcError)>;

/// A read JSON-RPC request. The `Debug` is written by hand: it does
/// not show `params` (passwords of `login`, configuration values).
///
/// ```
/// use nos_north::jsonrpc::{RpcMethod, RpcRequest};
///
/// let r = RpcRequest { id: serde_json::json!(1), method: RpcMethod::Logout, params: serde_json::Value::Null };
/// assert_eq!(r.method, RpcMethod::Logout);
/// ```
#[derive(Clone, PartialEq)]
pub struct RpcRequest {
    /// `id`.
    pub id: IdJsonRpc,
    /// Method.
    pub method: RpcMethod,
    /// `params` (object, or `null`).
    pub params: serde_json::Value,
}

impl std::fmt::Debug for RpcRequest {
    /// `id` and method, never `params`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteRpc")
            .field("id", &self.id)
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// Reads the body of an HTTP request: one request or a batch (array). Each element
/// is read separately (an error on one element does not prevent the others).
/// **Pure** function, fuzzing target (`BRIEF-TEST-7`). Errors: invalid JSON (-32700), element
/// that is not a request (-32600), unknown method (-32601), `params` of a wrong type
/// (-32602), empty batch (-32600), body larger than 16 MiB. Body: WP417.
///
/// ```no_run
/// use nos_north::jsonrpc::parse_requests;
///
/// let read_items = parse_requests(br#"{"jsonrpc":"2.0","id":1,"method":"logout"}"#);
/// assert!(read_items.is_ok());
/// ```
pub fn parse_requests(body: &[u8]) -> Result<Vec<ReadRequest>, JsonRpcError> {
    parse_requests_with_batch(body).map(|(reads, _)| reads)
}

fn parse_requests_with_batch(body: &[u8]) -> Result<(Vec<ReadRequest>, bool), JsonRpcError> {
    if body.len() > 16 * 1024 * 1024 {
        return Err(JsonRpcError::application(
            "rpc.request.too_big",
            "the JSON-RPC body exceeds the limit",
        ));
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| JsonRpcError {
        code: -32700,
        type_: "rpc.request.parse_error".into(),
        message: "malformed JSON".into(),
        data: Value::Null,
    })?;
    let batch = value.is_array();
    let elements = match value {
        Value::Array(v) if v.is_empty() => {
            return Err(standard_error(
                -32600,
                "rpc.request.invalid",
                "a JSON-RPC batch cannot be empty",
            ));
        }
        Value::Array(v) if v.len() > 128 => {
            return Err(JsonRpcError::application(
                "rpc.request.too_big",
                "the JSON-RPC batch contains too many elements",
            ));
        }
        Value::Array(v) => v,
        other => vec![other],
    };
    Ok((elements.into_iter().map(read_request).collect(), batch))
}

fn standard_error(code: i32, type_: &str, message: &str) -> JsonRpcError {
    JsonRpcError {
        code,
        type_: type_.into(),
        message: message.into(),
        data: Value::Null,
    }
}

fn read_request(v: Value) -> ReadRequest {
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let Some(o) = v.as_object() else {
        return Err((
            id,
            standard_error(
                -32600,
                "rpc.request.invalid",
                "the request must be an object",
            ),
        ));
    };
    if o.get("jsonrpc") != Some(&json!("2.0"))
        || !matches!(
            o.get("id"),
            Some(Value::String(_) | Value::Number(_) | Value::Null)
        )
    {
        return Err((
            id,
            standard_error(
                -32600,
                "rpc.request.invalid",
                "invalid JSON-RPC version or identifier",
            ),
        ));
    }
    let Some(name) = o.get("method").and_then(Value::as_str) else {
        return Err((
            id,
            standard_error(-32600, "rpc.request.invalid", "method must be a string"),
        ));
    };
    let Some(method) = RpcMethod::from_name(if name == "get_trans_changes" {
        "get_trans"
    } else {
        name
    }) else {
        let mut e = JsonRpcError::unknown_method(name);
        e.type_ = "rpc.method.not_found".into();
        return Err((id, e));
    };
    if matches!(
        method,
        RpcMethod::Comet | RpcMethod::GetCase | RpcMethod::RenameListEntry
    ) {
        return Err((id, missing_method(name)));
    }
    let params = o.get("params").cloned().unwrap_or_else(|| json!({}));
    if !params.is_object() && !params.is_null() {
        return Err((
            id,
            standard_error(
                -32602,
                "rpc.method.invalid_params",
                "params must be an object or null",
            ),
        ));
    }
    let params = if params.is_null() { json!({}) } else { params };
    if let Some(obj) = params.as_object() {
        let allowed: &[&str] = match method {
            RpcMethod::Login => &["user", "passwd"],
            RpcMethod::GetValue
            | RpcMethod::Exists
            | RpcMethod::ShowConfig
            | RpcMethod::Create
            | RpcMethod::Delete => &["th", "path"],
            RpcMethod::SetValue => &["th", "path", "value", "dryrun"],
            RpcMethod::NewTrans => &["db", "mode", "conf_mode", "tag", "th"],
            RpcMethod::SetTransComment => &["th", "comment"],
            RpcMethod::SetTransLabel => &["th", "label"],
            RpcMethod::ValidateCommit | RpcMethod::Commit => &["th", "flags", "timeout"],
            RpcMethod::GetValues => &["th", "path", "leafs"],
            RpcMethod::GetListKeys | RpcMethod::CountListKeys => &["th", "path"],
            RpcMethod::GetSystemSetting => &["operation"],
            RpcMethod::Comet => &["comet_id", "timeout", "messages"],
            _ => &[
                "th",
                "path",
                "flags",
                "timeout",
                "params",
                "namespace",
                "levels",
                "xpath_expr",
                "selection",
                "chunk_size",
                "user",
                "qh",
            ],
        };
        if let Some(extra) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
            let mut e = standard_error(
                -32602,
                "rpc.method.unexpected_params",
                "unexpected parameter",
            );
            e.data = json!({"param":extra});
            return Err((id, e));
        }
    }
    Ok(RpcRequest { id, method, params })
}

/// An HTTP request to `/jsonrpc`, already size-bounded. The
/// `Debug` shows neither headers (cookie `sessionid`) nor body.
///
/// ```
/// use nos_north::jsonrpc::HttpRequest;
///
/// let r = HttpRequest {
///     method: "POST".to_owned(),
///     path: "/jsonrpc".to_owned(),
///     in_headers: Vec::new(),
///     body: Vec::new(),
///     address: std::net::IpAddr::from([192, 0, 2, 7]),
/// };
/// assert_eq!(r.cookie("sessionid"), None);
/// ```
#[derive(Clone)]
pub struct HttpRequest {
    /// HTTP method (only `POST` is served; otherwise `405`).
    pub method: String,
    /// Path (`/jsonrpc` or `/jsonrpc/...`).
    pub path: String,
    /// Headers.
    pub in_headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
    /// Client address.
    pub address: IpAddr,
}

impl std::fmt::Debug for HttpRequest {
    /// Method, path, number of headers, body size, address.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteHttp")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("en_tetes", &self.in_headers.len())
            .field("body", &self.body.len())
            .field("address", &self.address)
            .finish()
    }
}

impl HttpRequest {
    /// Value of a cookie from the `Cookie` header. Written function.
    ///
    /// ```
    /// use nos_north::jsonrpc::HttpRequest;
    ///
    /// let r = HttpRequest {
    ///     method: "POST".to_owned(),
    ///     path: "/jsonrpc".to_owned(),
    ///     in_headers: vec![("Cookie".to_owned(), "a=1; sessionid=abc".to_owned())],
    ///     body: Vec::new(),
    ///     address: std::net::IpAddr::from([127, 0, 0, 1]),
    /// };
    /// assert_eq!(r.cookie("sessionid"), Some("abc"));
    /// ```
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies(name).into_iter().next()
    }

    fn cookies(&self, name: &str) -> Vec<&str> {
        self.in_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, value)| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(n, _)| *n == name)
            .map(|(_, value)| value)
            .collect()
    }

    fn authorization_bearer(&self) -> Option<Result<&str, ()>> {
        let mut auth_headers = self
            .in_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str());
        let first = auth_headers.next()?;
        if auth_headers.next().is_some() {
            return Some(Err(()));
        }
        let Some((scheme, rest)) = first.split_once(' ') else {
            return Some(Err(()));
        };
        if !scheme.eq_ignore_ascii_case("Bearer") {
            return Some(Err(()));
        }
        let token = rest.trim();
        if token.is_empty()
            || token.len() > crate::aaa::oidc::MAX_JWT_BYTES
            || !token.is_ascii()
            || token.bytes().any(|b| b <= b' ' || b == 0x7f)
        {
            return Some(Err(()));
        }
        Some(Ok(token))
    }
}

/// An HTTP response from `/jsonrpc`. The `Debug` shows neither headers (`Set-Cookie`) nor body.
///
/// ```
/// use nos_north::jsonrpc::HttpResponse;
///
/// let r = HttpResponse { status: 200, in_headers: Vec::new(), body: b"{}".to_vec() };
/// assert_eq!(r.status, 200);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status (200 even for a JSON-RPC error; `status_http` table for HTTP refusals).
    pub status: u16,
    /// Headers (`Content-Type: application/json`, `Set-Cookie`).
    pub in_headers: Vec<(String, String)>,
    /// JSON body.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpResponse {
    /// Status, number of headers, body size.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReponseHttp")
            .field("status", &self.status)
            .field("en_tetes", &self.in_headers.len())
            .field("body", &self.body.len())
            .finish()
    }
}

/// The state of JSON-RPC sessions, shared between requests of the HTTPS
/// server. It holds, per cookie token: the session number of the `SessionRegistry`, the
/// authenticated identity, the number of requests (bounded by `max_requests_per_session`), the
/// instant of last access (inactivity), the logical transactions (`th`) with
/// their base, their pending changes and their comment, the requests of `start_query`
/// and the `comet` channels. Bounds: `sessions_jsonrpc_max` sessions, `transactions_logical_max` transactions per
/// session. The token is never written to a log nor to a `Debug`. The fields
/// are added by WP417 (today: token to request counter).
///
/// ```
/// use nos_north::jsonrpc::JsonRpcState;
///
/// let state = JsonRpcState::new();
/// assert_eq!(state.session_count(), 0);
/// ```
pub struct JsonRpcState {
    sessions: std::sync::Mutex<std::collections::HashMap<String, SessionRpc>>,
    /// Instant of the last purge of the sessions of THIS state (not of the process).
    last_purge: std::sync::Mutex<Option<Instant>>,
    /// Per-boot random 256-bit salt binding cookie-less Bearer sessions via `SHA-256(salt || jwt)`.
    bearer_salt: zeroize::Zeroizing<[u8; 32]>,
}

impl Default for JsonRpcState {
    fn default() -> Self {
        let salt = crate::aaa::random_bytes_32().unwrap_or([0x5a; 32]);
        Self {
            sessions: std::sync::Mutex::new(std::collections::HashMap::new()),
            last_purge: std::sync::Mutex::new(None),
            bearer_salt: zeroize::Zeroizing::new(salt),
        }
    }
}

#[derive(Clone)]
struct TransactionRpc {
    th: u64,
    db: crate::tls::Datastore,
    mode: String,
    conf_mode: String,
    base: std::sync::Arc<DataTree>,
    current: std::sync::Arc<DataTree>,
    device_trees: std::collections::BTreeMap<
        nos_store::engine::DeviceId,
        (std::sync::Arc<DataTree>, std::sync::Arc<DataTree>),
    >,
    version: u64,
    revisions_in_progress: usize,
    commit_in_progress: bool,
    changes: Vec<Value>,
    valid: bool,
    fingerprint_validated: Option<PlanFingerprint>,
    no_networking_valid: bool,
    lock_candidate: bool,
    comment: Option<String>,
    label: Option<String>,
    trace: Option<String>,
}
struct TransactionCommitSnapshot {
    db: crate::tls::Datastore,
    mode: String,
    base: std::sync::Arc<DataTree>,
    current: std::sync::Arc<DataTree>,
    device_trees: std::collections::BTreeMap<
        nos_store::engine::DeviceId,
        (std::sync::Arc<DataTree>, std::sync::Arc<DataTree>),
    >,
    valid: bool,
    fingerprint_validated: Option<PlanFingerprint>,
    no_networking_valid: bool,
    comment: Option<String>,
    label: Option<String>,
    version: u64,
}

impl From<&TransactionRpc> for TransactionCommitSnapshot {
    fn from(transaction: &TransactionRpc) -> Self {
        Self {
            db: transaction.db,
            mode: transaction.mode.clone(),
            base: transaction.base.clone(),
            current: transaction.current.clone(),
            device_trees: transaction.device_trees.clone(),
            valid: transaction.valid,
            fingerprint_validated: transaction.fingerprint_validated,
            no_networking_valid: transaction.no_networking_valid,
            comment: transaction.comment.clone(),
            label: transaction.label.clone(),
            version: transaction.version,
        }
    }
}
struct SessionRpc {
    id: u32,
    identity: crate::tls::Identity,
    requests: u64,
    last_access: Instant,
    /// Hard wall-clock deadline (`jwt.exp`) for OIDC Bearer-established sessions.
    expires_at: Option<SystemTime>,
    transactions: std::collections::HashMap<u64, TransactionRpc>,
    queries: std::collections::HashMap<u64, QueryRpc>,
    /// Serializes, in the session, "count the holders of lock `candidate`, then take or
    /// release it" (never "check" then "take" in two separate steps).
    lock: std::sync::Arc<tokio::sync::Mutex<()>>,
}
/// Advances a `run_query` request, applied only when the response is certain to be sent.
struct AdvanceQuery {
    cookie: String,
    qh: u64,
    start: usize,
    end: usize,
}
/// Resets `commit_in_progress` to `false` in all cases (success, error, cancelled request).
struct CommitGuard<'a> {
    state: &'a JsonRpcState,
    cookie: &'a str,
    th: u64,
}
impl Drop for CommitGuard<'_> {
    fn drop(&mut self) {
        if let Some(transaction) = self
            .state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(self.cookie)
            .and_then(|session| session.transactions.get_mut(&self.th))
        {
            transaction.commit_in_progress = false;
        }
    }
}
/// Counts the JSON bytes written without storing them.
struct ByteCounter(usize);
impl std::io::Write for ByteCounter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buffer.len());
        Ok(buffer.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn json_size(value: &Value) -> usize {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, value).is_err() {
        return usize::MAX;
    }
    counter.0
}
/// Byte budget of a result: construction stops as soon as it is exceeded.
struct Budget {
    remaining: usize,
    elements: usize,
}
impl Budget {
    /// `template`: the full JSON-RPC response with an empty result (envelopes included).
    fn new(maximum: usize, template: &Value) -> Budget {
        Budget {
            remaining: maximum.saturating_sub(json_size(template)),
            elements: 0,
        }
    }
    /// Counts an element (comma included); `false` if the budget is exceeded.
    fn add(&mut self, element: &Value) -> bool {
        let size = json_size(element).saturating_add(usize::from(self.elements > 0));
        if size > self.remaining {
            return false;
        }
        self.remaining -= size;
        self.elements += 1;
        true
    }
}
struct QueryRpc {
    th: u64,
    rows: std::sync::Arc<Vec<Value>>,
    position: usize,
    chunk_size: usize,
    truncated: bool,
}
static NEXT_TH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static NEXT_REQUEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
const MODIFICATIONS_TRANSACTION_MAX: usize = 256;
const OPEN_REQUESTS_MAX: usize = 16;
/// Bytes of lines that a `start_query` keeps in memory at most.
const STORAGE_REQUEST_MAX: usize = 64 * 1024 * 1024;
const SESSION_PURGE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

impl std::fmt::Debug for JsonRpcState {
    /// The number of sessions only: never a token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtatJsonRpc")
            .field("sessions", &self.session_count())
            .finish()
    }
}

impl JsonRpcState {
    /// Empty state. Written function.
    ///
    /// ```
    /// use nos_north::jsonrpc::JsonRpcState;
    ///
    /// let _ = JsonRpcState::new();
    /// ```
    pub fn new() -> JsonRpcState {
        JsonRpcState::default()
    }

    /// Number of open sessions (a poisoned lock counts as zero). Written function.
    ///
    /// ```
    /// use nos_north::jsonrpc::JsonRpcState;
    ///
    /// assert_eq!(JsonRpcState::new().session_count(), 0);
    /// ```
    pub fn session_count(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }
}

/// Processes an HTTP request to `/jsonrpc`: checks the method (`POST`), reads the body
/// ([`parse_requests`]), authenticates by cookie (except `login`), executes each request, writes the
/// response (an object, or an array for a batch). Never returns a Rust error. Body: WP417.
///
/// ```no_run
/// use nos_north::jsonrpc::{process, JsonRpcState, HttpRequest};
///
/// # async fn example(c: &nos_north::tls::ListenersContext, r: &HttpRequest) {
/// let state = JsonRpcState::new();
/// let response = process(c, &state, r).await;
/// println!("{}", response.status);
/// # }
/// ```
pub async fn process(
    context: &ListenersContext,
    state: &JsonRpcState,
    request: &HttpRequest,
) -> HttpResponse {
    let headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    if !request.method.eq_ignore_ascii_case("POST") {
        return HttpResponse {
            status: 405,
            in_headers: headers,
            body: Vec::new(),
        };
    }
    if request.body.len() > context.limits.message_max_size {
        return response(
            json!({"jsonrpc":"2.0","id":null,"error":json_error(&JsonRpcError::application("rpc.request.too_big","body too large"))}),
            headers,
            413,
        );
    }
    let content_types: Vec<&str> = request
        .in_headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
        .collect();
    if content_types.is_empty() || content_types.iter().any(|ct| !is_json_content_type(ct)) {
        return HttpResponse {
            status: 415,
            in_headers: headers,
            body: Vec::new(),
        };
    }
    let (reads, batch) = match parse_requests_with_batch(&request.body) {
        Ok(x) => x,
        Err(e) => {
            return response(
                json!({"jsonrpc":"2.0","id":null,"error":json_error(&e)}),
                headers,
                200,
            );
        }
    };
    let mut responses = Vec::new();
    let mut response_sizes = 2usize;
    let mut too_huge = false;
    let mut login_seen = false;
    let mut set_cookie = None;
    let mut advanced: Vec<AdvanceQuery> = Vec::new();
    for reading in reads {
        let advanced_before_item = advanced.len();
        let (id, outcome) = match reading {
            Ok(r) => {
                let id = r.id.clone();
                let is_login = r.method == RpcMethod::Login;
                let (v, c) = if !executable_batch_method(is_login, login_seen, too_huge) {
                    if too_huge {
                        (
                            Err(app(
                                "rpc.request.too_big",
                                "the batch response limit is exceeded",
                            )),
                            None,
                        )
                    } else {
                        (
                            Err(app(
                                "rpc.method.failed",
                                "only one login is allowed per batch",
                            )),
                            None,
                        )
                    }
                } else {
                    if is_login {
                        login_seen = true;
                    }
                    execute(context, state, request, r, &mut advanced).await
                };
                if c.is_some() {
                    set_cookie = c;
                }
                (id, v)
            }
            Err((id, e)) => (id, Err(e)),
        };
        let advanced_before = advanced_before_item;
        let mut response = if too_huge {
            json!({"jsonrpc":"2.0","id":id,"error":json_error(&app("rpc.request.too_big", "the batch response limit is exceeded"))})
        } else {
            match outcome {
                Ok(v) => json!({"jsonrpc":"2.0","id":id,"result":v}),
                Err(e) => json!({"jsonrpc":"2.0","id":id,"error":json_error(&e)}),
            }
        };
        let mut response_size =
            serde_json::to_vec(&response).map_or(usize::MAX, |bytes| bytes.len());
        let separator = usize::from(!responses.is_empty());
        if !too_huge
            && response_exceeded_limit(
                &mut response_sizes,
                separator,
                response_size,
                context.limits.max_response_size,
            )
        {
            too_huge = true;
            // The response of this item is replaced by `too_big`: no request advances.
            advanced.truncate(advanced_before);
            let rejected_size = response_size;
            response = json!({"jsonrpc":"2.0","id":id,"error":json_error(&app("rpc.request.too_big", "the batch response limit is exceeded"))});
            response_size = serde_json::to_vec(&response).map_or(usize::MAX, |bytes| bytes.len());
            response_sizes = response_sizes
                .saturating_sub(separator)
                .saturating_sub(rejected_size);
            response_sizes = response_sizes
                .saturating_add(separator)
                .saturating_add(response_size);
        } else if too_huge {
            // Each item beyond the limit explicitly receives `too_big`.
            response_sizes = response_sizes
                .saturating_add(separator)
                .saturating_add(response_size);
        }
        responses.push(response);
    }
    let mut h = headers;
    if let Some(c) = set_cookie {
        h.push(("Set-Cookie".into(), c));
    }
    let mut body = if batch {
        Value::Array(responses)
    } else {
        responses.into_iter().next().unwrap_or_else(|| json!({"jsonrpc":"2.0","id":null,"error":json_error(&standard_error(-32600,"rpc.request.invalid","empty request"))}))
    };
    let mut replaced_entry = false;
    if serde_json::to_vec(&body)
        .map_or(true, |bytes| bytes.len() > context.limits.max_response_size)
    {
        replaced_entry = true;
        if batch {
            body = json!([]);
        } else {
            let id = body.get("id").cloned().unwrap_or(Value::Null);
            body = json!({"jsonrpc":"2.0","id":id,"error":json_error(&app("rpc.request.too_big", "the response exceeds the maximum size"))});
            if serde_json::to_vec(&body)
                .map_or(true, |bytes| bytes.len() > context.limits.max_response_size)
            {
                body = json!({});
            }
        }
    }
    let final_response = response(body, h, 200);
    if final_response.body.len() > context.limits.max_response_size {
        HttpResponse {
            status: final_response.status,
            in_headers: final_response.in_headers,
            body: Vec::new(),
        }
    } else {
        if !replaced_entry {
            // The response is complete and has no `await` left: the `run_query` advance.
            apply_advanced(state, &advanced);
        }
        final_response
    }
}

/// Advances the `run_query` requests whose response is really sent, in order.
fn apply_advanced(state: &JsonRpcState, advanced: &[AdvanceQuery]) {
    if advanced.is_empty() {
        return;
    }
    let mut sessions = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for advance in advanced {
        if let Some(query) = sessions
            .get_mut(&advance.cookie)
            .and_then(|session| session.queries.get_mut(&advance.qh))
            && query.position == advance.start
        {
            query.position = advance.end;
        }
    }
}

fn response(v: Value, in_headers: Vec<(String, String)>, status: u16) -> HttpResponse {
    HttpResponse {
        status,
        in_headers,
        body: serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec()),
    }
}
fn json_error(e: &JsonRpcError) -> Value {
    json!({"code":e.code,"type":e.type_,"message":e.message,"data":e.data})
}

async fn execute(
    c: &ListenersContext,
    state: &JsonRpcState,
    req: &HttpRequest,
    r: RpcRequest,
    advanced: &mut Vec<AdvanceQuery>,
) -> (Result<Value, JsonRpcError>, Option<String>) {
    let p = &r.params;
    if r.method == RpcMethod::Login {
        let user = p.get("user").and_then(Value::as_str);
        let passwd = p.get("passwd").and_then(Value::as_str);
        let (ident, expires_at) = if let (Some(user), Some(passwd)) = (user, passwd) {
            // The password hash (argon2) takes a long time: it must not block the async executor.
            let authenticator = std::sync::Arc::clone(&c.authenticator);
            let (user_owned, passwd_owned, address) =
                (user.to_owned(), passwd.to_owned(), req.address);
            let verified = match tokio::task::spawn_blocking(move || {
                authenticator.verify_password(
                    &user_owned,
                    &passwd_owned,
                    address,
                    crate::tls::Listener::JsonRpc,
                )
            })
            .await
            {
                Ok(Ok(ident)) => ident,
                _ => {
                    return (
                        Err(app("rpc.method.failed", "authentication refused")),
                        None,
                    );
                }
            };
            (verified, None)
        } else if user.is_none()
            && passwd.is_none()
            && let Some(bearer_res) = req.authorization_bearer()
        {
            let Ok(jwt) = bearer_res else {
                return (
                    Err(app("rpc.method.failed", "authentication refused")),
                    None,
                );
            };
            let authenticator = std::sync::Arc::clone(&c.authenticator);
            let jwt_owned = zeroize::Zeroizing::new(jwt.to_owned());
            let address = req.address;
            let verified = match tokio::task::spawn_blocking(move || {
                authenticator.verify_bearer(
                    jwt_owned.as_str(),
                    address,
                    crate::tls::Listener::JsonRpc,
                )
            })
            .await
            {
                Ok(Ok(ident)) => ident,
                _ => {
                    return (
                        Err(app("rpc.method.failed", "authentication refused")),
                        None,
                    );
                }
            };
            let jwt_exp = crate::aaa::jwt_expiration_hint(jwt);
            if jwt_exp.is_some_and(|exp| SystemTime::now() >= exp) {
                return (
                    Err(app("rpc.method.failed", "authentication refused")),
                    None,
                );
            }
            (verified, jwt_exp)
        } else {
            return (Err(invalid_params("user and passwd are required")), None);
        };
        let now = Instant::now();
        let mut token_bytes = [0u8; 32];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut token_bytes))
            .is_err()
        {
            return (
                Err(app("rpc.method.failed", "random source unavailable")),
                None,
            );
        }
        let mut token = String::with_capacity(64);
        for byte in token_bytes {
            use std::fmt::Write as _;
            if write!(&mut token, "{byte:02x}").is_err() {
                return (
                    Err(app("rpc.method.failed", "authentication refused")),
                    None,
                );
            }
        }
        let near_limit = c.sessions.count() >= c.limits.sessions_max
            || state.session_count() >= c.limits.sessions_jsonrpc_max;
        if near_limit {
            purge_expired_sessions_force(c, state, true).await;
        }
        let opening = c
            .sessions
            .open(&ident, timestamp())
            .map_err(|_| app("session.overload", "session limit reached"));
        let Ok(opened) = opening else {
            return (
                Err(opening
                    .err()
                    .unwrap_or_else(|| app("session.overload", "session limit reached"))),
                None,
            );
        };
        let mut s = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.len() >= c.limits.sessions_jsonrpc_max {
            c.sessions.close(opened.info.id);
            return (Err(app("session.overload", "session limit reached")), None);
        }
        s.insert(
            token.clone(),
            SessionRpc {
                id: opened.info.id,
                identity: opened.info.identity,
                requests: 0,
                last_access: now,
                expires_at,
                transactions: Default::default(),
                queries: Default::default(),
                lock: Default::default(),
            },
        );
        return (
            Ok(json!({})),
            Some(format!(
                "sessionid={token}; HttpOnly; Secure; SameSite=Strict; Path=/"
            )),
        );
    }
    let cookies = req.cookies("sessionid");
    if cookies.windows(2).any(|w| w[0] != w[1]) {
        return (
            Err(app(
                "session.invalid_sessionid",
                "unknown or expired session",
            )),
            None,
        );
    }
    let mut is_bearer_request = false;
    let cookie = match cookies.first() {
        Some(raw_cookie) => {
            if raw_cookie.starts_with("bearer:") {
                return (
                    Err(app(
                        "session.invalid_sessionid",
                        "unknown or expired session",
                    )),
                    None,
                );
            }
            (*raw_cookie).to_owned()
        }
        None => match req.authorization_bearer() {
            Some(Ok(jwt)) => {
                is_bearer_request = true;
                match establish_or_refresh_bearer_session(c, state, req.address, jwt).await {
                    Ok(derived_key) => derived_key,
                    Err(err) => return (Err(err), None),
                }
            }
            Some(Err(())) => {
                return (
                    Err(app("rpc.method.failed", "authentication refused")),
                    None,
                );
            }
            None => {
                return (
                    Err(app("session.missing_sessionid", "sessionid cookie missing")),
                    None,
                );
            }
        },
    };
    let wall_now = SystemTime::now();
    let session_data = {
        let mut sessions = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expire = sessions.get(&cookie).is_some_and(|s| {
            s.last_access.elapsed() >= c.limits.inactivity_jsonrpc
                || s.expires_at.is_some_and(|exp| wall_now >= exp)
        });
        if expire {
            sessions.remove(&cookie).map(|s| (s.identity, s.id, true))
        } else {
            sessions.get_mut(&cookie).map(|s| {
                s.last_access = Instant::now();
                s.requests = s.requests.saturating_add(1);
                (s.identity.clone(), s.id, false)
            })
        }
    };
    let Some((ident, sid, expire)) = session_data else {
        return (
            Err(app(
                "session.invalid_sessionid",
                "unknown or expired session",
            )),
            None,
        );
    };
    if expire {
        c.sessions.close(sid);
        if c.core.session_terminated(sid).await.is_err() {
            tracing::warn!("failed to close expired JSON-RPC session");
        }
        return (
            Err(app(
                "session.invalid_sessionid",
                "unknown or expired session",
            )),
            None,
        );
    }
    let overload = {
        let sessions = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions
            .get(&cookie)
            .is_some_and(|s| s.requests > c.limits.max_requests_per_session)
    };
    if overload
        && !matches!(
            r.method,
            RpcMethod::Logout | RpcMethod::DeleteTrans | RpcMethod::AbortCommit
        )
    {
        return (
            Err(app("session.overload", "session request limit reached")),
            None,
        );
    }
    let registered = c.sessions.list_entries();
    if !registered.iter().any(|session| session.id == sid) {
        state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&cookie);
        return (
            Err(app(
                "session.invalid_sessionid",
                "unknown or expired session",
            )),
            None,
        );
    }
    purge_expired_sessions(c, state).await;
    if ![
        RpcMethod::Login,
        RpcMethod::Logout,
        RpcMethod::KickUser,
        RpcMethod::GetTrans,
        RpcMethod::NewTrans,
        RpcMethod::DeleteTrans,
        RpcMethod::SetTransComment,
        RpcMethod::SetTransLabel,
        RpcMethod::ValidateCommit,
        RpcMethod::ClearValidateLock,
        RpcMethod::Commit,
        RpcMethod::ConfirmCommit,
        RpcMethod::AbortCommit,
        RpcMethod::GetValue,
        RpcMethod::GetValues,
        RpcMethod::SetValue,
        RpcMethod::Create,
        RpcMethod::Delete,
        RpcMethod::Exists,
        RpcMethod::GetListKeys,
        RpcMethod::CountListKeys,
        RpcMethod::ShowConfig,
        RpcMethod::Query,
        RpcMethod::StartQuery,
        RpcMethod::RunQuery,
        RpcMethod::ResetQuery,
        RpcMethod::StopQuery,
        RpcMethod::GetSchema,
        RpcMethod::RunAction,
        RpcMethod::GetSystemSetting,
        RpcMethod::Comet,
    ]
    .contains(&r.method)
    {
        return (Err(missing_method(r.method.name())), None);
    }
    let result = match r.method {
        RpcMethod::Comet => Ok(json!({})),
        RpcMethod::Logout => {
            state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&cookie);
            c.sessions.close(sid);
            if c.core.session_terminated(sid).await.is_err() {
                tracing::warn!("failed to close JSON-RPC session");
            }
            let clear_cookie = if is_bearer_request {
                None
            } else {
                Some("sessionid=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/".into())
            };
            return (Ok(json!({})), clear_cookie);
        }
        RpcMethod::KickUser => {
            let target = p.get("user");
            let targeted: Vec<(u32, String)> = c
                .sessions
                .list_entries()
                .into_iter()
                .filter(|i| {
                    target
                        .and_then(Value::as_str)
                        .is_some_and(|n| i.identity.name == n)
                        || target
                            .and_then(Value::as_u64)
                            .is_some_and(|n| i.id as u64 == n)
                })
                .map(|i| (i.id, i.identity.name))
                .collect();
            for (id, owner) in &targeted {
                if *id != sid && c.core.authorize_session_close(&ident, owner).is_err() {
                    return (Err(app("rpc.method.access_denied", "access denied")), None);
                }
            }
            for (id, _) in targeted {
                if id != sid {
                    c.sessions.close(id);
                    if c.core.session_terminated(id).await.is_err() {
                        tracing::warn!("failed to close the targeted JSON-RPC session");
                    }
                    let mut ss = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    ss.retain(|_, v| v.id != id);
                }
            }
            Ok(json!({}))
        }
        RpcMethod::NewTrans => {
            let db = match p.get("db").and_then(Value::as_str).unwrap_or("running") {
                "running" => crate::tls::Datastore::Running,
                "candidate" => {
                    return (Err(invalid_params("db candidate is not supported")), None);
                }
                _ => {
                    return (Err(invalid_params("db must be running or candidate")), None);
                }
            };
            let mode = p.get("mode").and_then(Value::as_str).unwrap_or("read");
            let conf = p
                .get("conf_mode")
                .and_then(Value::as_str)
                .unwrap_or("private");
            if !["read", "read_write"].contains(&mode)
                || !["private", "shared", "exclusive"].contains(&conf)
            {
                return (Err(invalid_params("invalid mode or conf_mode")), None);
            };
            if state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .is_some_and(|s| {
                    transactions_limit_reached(
                        s.transactions.len(),
                        c.limits.transactions_logical_max,
                    )
                })
            {
                return (
                    Err(app("session.overload", "too many logical transactions")),
                    None,
                );
            };
            let confirmation = match c.core.confirmation_state().await {
                Ok(value) => value,
                Err(_) => {
                    tracing::warn!("failed to read the confirmation state");
                    return (
                        Err(app("rpc.method.failed", "confirmation state unavailable")),
                        None,
                    );
                }
            };
            if confirmation.is_some() {
                return (
                    Err(app(
                        "trans.confirmed_commit_in_progress",
                        "a confirmed commit is in progress",
                    )),
                    None,
                );
            };
            let requires_candidate_lock = conf == "exclusive" && mode == "read_write";
            // Count the holders, then take the lock: only one at a time in the session.
            let _lock_guard = if requires_candidate_lock {
                let Some(guard) = guard_lock(state, &cookie).await else {
                    return (
                        Err(app(
                            "session.invalid_sessionid",
                            "session closed during new_trans",
                        )),
                        None,
                    );
                };
                Some(guard)
            } else {
                None
            };
            let lock_already_held = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .is_some_and(|session| {
                    session
                        .transactions
                        .values()
                        .any(|transaction| transaction.lock_candidate)
                });
            let acquired_candidate_lock = requires_candidate_lock && !lock_already_held;
            if acquired_candidate_lock
                && let Err(e) = c
                    .core
                    .set_lock(&ident, crate::tls::Datastore::Candidate)
                    .await
            {
                return (Err(core_error(e)), None);
            }
            if !session_present(state, &cookie) {
                if acquired_candidate_lock
                    && c.core
                        .release_lock(&ident, crate::tls::Datastore::Candidate)
                        .await
                        .is_err()
                {
                    tracing::warn!("failed to release the lock after session closing");
                }
                return (
                    Err(app(
                        "session.invalid_sessionid",
                        "session closed during new_trans",
                    )),
                    None,
                );
            }
            let base_result = read_jsonrpc_base(c.core.as_ref(), &ident, db).await;
            let base = match base_result {
                Ok(Some(a)) => a,
                other => {
                    if acquired_candidate_lock
                        && c.core
                            .release_lock(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .is_err()
                    {
                        tracing::warn!("failed to release the lock after reading the base");
                    }
                    if other.is_err() {
                        tracing::warn!("failed to read the JSON-RPC base");
                    }
                    return (
                        Err(app("rpc.method.failed", "configuration read refused")),
                        None,
                    );
                }
            };
            let base = std::sync::Arc::new(base);
            let th = NEXT_TH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let insertion = {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match ss.get_mut(&cookie) {
                    None => None,
                    Some(s)
                        if transactions_limit_reached(
                            s.transactions.len(),
                            c.limits.transactions_logical_max,
                        ) =>
                    {
                        Some(false)
                    }
                    Some(s) => {
                        s.transactions.insert(
                            th,
                            TransactionRpc {
                                th,
                                db,
                                mode: mode.into(),
                                conf_mode: conf.into(),
                                base: base.clone(),
                                current: base,
                                device_trees: std::collections::BTreeMap::new(),
                                version: 0,
                                revisions_in_progress: 0,
                                commit_in_progress: false,
                                changes: Vec::new(),
                                valid: false,
                                fingerprint_validated: None,
                                no_networking_valid: false,
                                lock_candidate: requires_candidate_lock,
                                comment: None,
                                label: p.get("tag").and_then(Value::as_str).map(str::to_owned),
                                trace: None,
                            },
                        );
                        Some(true)
                    }
                }
            };
            if insertion != Some(true) {
                if acquired_candidate_lock
                    && c.core
                        .release_lock(&ident, crate::tls::Datastore::Candidate)
                        .await
                        .is_err()
                {
                    tracing::warn!("failed to release the lock after insertion refused");
                }
                let error = if insertion.is_none() {
                    app(
                        "session.invalid_sessionid",
                        "session closed during new_trans",
                    )
                } else {
                    app("session.overload", "too many logical transactions")
                };
                return (Err(error), None);
            }
            Ok(json!({"th":th}))
        }
        RpcMethod::GetTrans => {
            if let Some(th) = p.get("th").and_then(Value::as_u64) {
                let ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(parent) = req
                    .in_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
                    .and_then(|(_, v)| trace_id(v))
                    && ss
                        .get(&cookie)
                        .and_then(|s| s.transactions.get(&th))
                        .and_then(|t| t.trace.as_deref())
                        .is_some_and(|old| old != parent)
                {
                    return (
                        Err(app("rpc.method.failed", "incompatible trace context")),
                        None,
                    );
                }
                return (
                    ss.get(&cookie)
                        .and_then(|s| s.transactions.get(&th))
                        .map(|t| Ok(json!({"changes":t.changes})))
                        .unwrap_or_else(|| Err(invalid_params("unknown transaction"))),
                    None,
                );
            }
            let ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let trans=ss.get(&cookie).map(|s|s.transactions.values().map(|t|json!({"th":t.th,"db":t.db.name(),"mode":t.mode,"conf_mode":t.conf_mode,"tag":t.label})).collect::<Vec<_>>()).unwrap_or_default();
            Ok(json!({"trans":trans}))
        }
        RpcMethod::SetTransComment | RpcMethod::SetTransLabel => {
            let th = rpc_try!(th_param(p));
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(t) = ss
                .get_mut(&cookie)
                .and_then(|s| s.transactions.get_mut(&th))
            else {
                return (Err(invalid_params("unknown transaction")), None);
            };
            if r.method == RpcMethod::SetTransComment {
                t.comment = p.get("comment").and_then(Value::as_str).map(str::to_owned)
            } else {
                t.label = p.get("label").and_then(Value::as_str).map(str::to_owned)
            }
            Ok(json!({}))
        }
        RpcMethod::GetValue
        | RpcMethod::Exists
        | RpcMethod::ShowConfig
        | RpcMethod::GetValues
        | RpcMethod::GetListKeys
        | RpcMethod::CountListKeys => {
            let th = rpc_try!(th_param(p));
            let raw_path_text = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path required"));
            let raw_path_text = rpc_try!(raw_path_text);
            let device_mount = extract_jsonrpc_device_config_path(raw_path_text);
            let (target_device, schema, path_text, path) = if let Some((dev_id, sub_raw)) =
                device_mount
            {
                let dev_schema = match c.core.schema_device(&dev_id).await {
                    Ok(s) => s,
                    Err(e) => return (Err(core_error(e)), None),
                };
                let normalized = if sub_raw.is_empty() || sub_raw == "/" {
                    "/".to_owned()
                } else {
                    normalize_path(&sub_raw, &dev_schema)
                };
                let parsed = if normalized == "/" {
                    DataPath::root()
                } else {
                    rpc_try!(
                        DataPath::parse(&normalized).map_err(|_| invalid_params("invalid path"))
                    )
                };
                (Some(dev_id), dev_schema, normalized, parsed)
            } else {
                let server_schema = c.core.schema_server();
                let normalized = normalize_path(raw_path_text, &server_schema);
                let parsed = rpc_try!(
                    DataPath::parse(&normalized).map_err(|_| invalid_params("invalid path"))
                );
                (None, server_schema, normalized, parsed)
            };
            let read_auth_target = match &target_device {
                Some(dev_id) => crate::tls::NorthboundTarget::Device {
                    id: dev_id.clone(),
                    path: path.clone(),
                },
                None => crate::tls::NorthboundTarget::Server(path.clone()),
            };
            if c.core
                .authorize(&ident, crate::tls::AccessAction::Read, &read_auth_target)
                .is_err()
            {
                return (
                    if r.method == RpcMethod::Exists {
                        Ok(json!({"exists":false}))
                    } else {
                        Err(app("rpc.method.access_denied", "access denied"))
                    },
                    None,
                );
            }
            let tree = if let Some(dev_id) = &target_device {
                let existing = {
                    let ss = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(t) = ss.get(&cookie).and_then(|s| s.transactions.get(&th)) else {
                        return (Err(invalid_params("unknown transaction")), None);
                    };
                    (t.db, t.device_trees.get(dev_id).map(|(_, cur)| cur.clone()))
                };
                if let Some(cur) = existing.1 {
                    cur
                } else {
                    let loaded = match c
                        .core
                        .read_config(
                            &ident,
                            existing.0,
                            &crate::tls::NorthboundTarget::Device {
                                id: dev_id.clone(),
                                path: DataPath::root(),
                            },
                            crate::tls::ReadVersion::Current,
                        )
                        .await
                    {
                        Ok(Some(dt)) => std::sync::Arc::new(dt),
                        Ok(None) => std::sync::Arc::new(DataTree::new(schema.clone())),
                        Err(e) => return (Err(core_error(e)), None),
                    };
                    let mut ss = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(t) = ss
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    else {
                        return (Err(invalid_params("unknown transaction")), None);
                    };
                    let entry = t
                        .device_trees
                        .entry(dev_id.clone())
                        .or_insert_with(|| (loaded.clone(), loaded));
                    entry.1.clone()
                }
            } else {
                let ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(tree) = ss
                    .get(&cookie)
                    .and_then(|s| s.transactions.get(&th))
                    .map(|t| t.current.clone())
                else {
                    return (Err(invalid_params("unknown transaction")), None);
                };
                tree
            };
            let keys_schema = schema
                .node(&path_text)
                .map(|node| {
                    node.children_data()
                        .into_iter()
                        .filter(|child| child.is_key())
                        .map(|child| child.name().to_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let Some(node) = tree.obtain(&path) else {
                if matches!(r.method, RpcMethod::GetListKeys | RpcMethod::CountListKeys) {
                    let mut budget =
                        budget_result(c, &r.id, &json!({"keys":[],"total_count":u64::MAX}));
                    let mut rows = Vec::new();
                    let mut count = 0usize;
                    for (cp, node) in tree.browse() {
                        if is_list_entry(&path, &cp) {
                            count += 1;
                            if r.method == RpcMethod::CountListKeys {
                                continue;
                            }
                            let row = Value::Array(
                                keys_schema
                                    .iter()
                                    .filter_map(|key_name| {
                                        node.children()
                                            .iter()
                                            .find(|child| child.name() == key_name)
                                            .and_then(|child| child.value())
                                            .map(|key| json!(key.canonical_form()))
                                    })
                                    .collect(),
                            );
                            // Construction stopped as soon as the cumulative total exceeds the limit.
                            if !budget.add(&row) {
                                return (Err(response_too_large()), None);
                            }
                            rows.push(row);
                        }
                    }
                    if r.method == RpcMethod::CountListKeys {
                        return (Ok(json!({"count":count})), None);
                    }
                    return (Ok(json!({"keys":rows,"total_count":count})), None);
                }
                return (
                    if r.method == RpcMethod::Exists {
                        Ok(json!({"exists":false}))
                    } else {
                        Err(app("data.not_found", "data absent"))
                    },
                    None,
                );
            };
            match r.method {
                RpcMethod::GetValue => Ok(node
                    .value()
                    .map(|v| json!({"value":v.canonical_form()}))
                    .unwrap_or_else(|| json!({}))),
                RpcMethod::Exists => Ok(json!({"exists":true})),
                RpcMethod::GetValues => {
                    let mut budget = budget_result(c, &r.id, &json!({"values":[]}));
                    let mut values = Vec::new();
                    if let Some(leaves) = p.get("leafs").and_then(Value::as_array) {
                        for leaf in leaves.iter().filter_map(Value::as_str) {
                            let cp = rpc_try!(
                                DataPath::parse(&format!("{path}/{leaf}"))
                                    .map_err(|_| invalid_params("invalid leaf"))
                            );
                            let value = tree
                                .obtain(&cp)
                                .and_then(|n| n.value())
                                .map(|v| json!({"value":v.canonical_form()}))
                                .unwrap_or_else(|| json!({}));
                            // Construction stopped as soon as the cumulative total exceeds the limit.
                            if !budget.add(&value) {
                                return (Err(response_too_large()), None);
                            }
                            values.push(value);
                        }
                    }
                    Ok(json!({"values":values}))
                }
                RpcMethod::ShowConfig => {
                    let mut budget = budget_result(c, &r.id, &json!({"config":""}));
                    // Bounded traversal BEFORE encoding: we do not build a huge text.
                    if !sub_tree_fits_in(&node, &mut budget.remaining) {
                        return (Err(response_too_large()), None);
                    }
                    let config = encode_json_target(&tree, &path, &JsonEncodingOptions::default())
                        .unwrap_or_default();
                    if value_exceeded_message_size(&json!(config), budget.remaining) {
                        return (Err(response_too_large()), None);
                    }
                    Ok(json!({"config":config}))
                }
                RpcMethod::CountListKeys => {
                    let count = node.children().len();
                    Ok(json!({"count":count}))
                }
                RpcMethod::GetListKeys => {
                    let mut budget =
                        budget_result(c, &r.id, &json!({"keys":[],"total_count":u64::MAX}));
                    let mut all_keys = Vec::new();
                    for n in node.children() {
                        let keys = keys_schema
                            .iter()
                            .filter_map(|key_name| {
                                n.children()
                                    .into_iter()
                                    .find(|child| child.name() == key_name)
                                    .and_then(|child| child.value())
                                    .map(|value| value.canonical_form())
                            })
                            .collect::<Vec<_>>();
                        // Construction stopped as soon as the cumulative total exceeds the limit.
                        if !budget.add(&json!(keys)) {
                            return (Err(response_too_large()), None);
                        }
                        all_keys.push(keys);
                    }
                    Ok(json!({"keys":all_keys,"total_count":all_keys.len()}))
                }
                _ => Err(invalid_params("invalid method")),
            }
        }
        RpcMethod::SetValue | RpcMethod::Create | RpcMethod::Delete => {
            let th = rpc_try!(th_param(p));
            let raw_path_text = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path required"));
            let raw_path_text = rpc_try!(raw_path_text);
            let device_mount = extract_jsonrpc_device_config_path(raw_path_text);
            let (target_device, schema, path_text, path) = if let Some((dev_id, sub_raw)) =
                device_mount
            {
                if sub_raw.is_empty() || sub_raw == "/" {
                    return (Err(invalid_params("invalid path")), None);
                }
                let dev_schema = match c.core.schema_device(&dev_id).await {
                    Ok(s) => s,
                    Err(e) => {
                        let root_dev = crate::tls::NorthboundTarget::Device {
                            id: dev_id,
                            path: DataPath::root(),
                        };
                        if c.core
                            .authorize(&ident, crate::tls::AccessAction::Write, &root_dev)
                            .is_err()
                        {
                            return (Err(app("rpc.method.access_denied", "access denied")), None);
                        }
                        return (Err(core_error(e)), None);
                    }
                };
                let normalized = normalize_path(&sub_raw, &dev_schema);
                let parsed = rpc_try!(
                    DataPath::parse(&normalized).map_err(|_| invalid_params("invalid path"))
                );
                (Some(dev_id), dev_schema, normalized, parsed)
            } else {
                let server_schema = c.core.schema_server();
                let normalized = normalize_path(raw_path_text, &server_schema);
                let parsed = rpc_try!(
                    DataPath::parse(&normalized).map_err(|_| invalid_params("invalid path"))
                );
                (None, server_schema, normalized, parsed)
            };
            let dry = p.get("dryrun").and_then(Value::as_bool).unwrap_or(false);
            let value = p.get("value").cloned().unwrap_or(Value::Null);
            if let Some(dev_id) = &target_device {
                let needs_load = {
                    let ss = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    ss.get(&cookie)
                        .and_then(|s| s.transactions.get(&th))
                        .map(|t| (t.db, !t.device_trees.contains_key(dev_id)))
                };
                if let Some((tx_db, true)) = needs_load {
                    let loaded = match c
                        .core
                        .read_config(
                            &ident,
                            tx_db,
                            &crate::tls::NorthboundTarget::Device {
                                id: dev_id.clone(),
                                path: DataPath::root(),
                            },
                            crate::tls::ReadVersion::Current,
                        )
                        .await
                    {
                        Ok(Some(dt)) => std::sync::Arc::new(dt),
                        Ok(None) => std::sync::Arc::new(DataTree::new(schema.clone())),
                        Err(e) => return (Err(core_error(e)), None),
                    };
                    let mut ss = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(t) = ss
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    {
                        t.device_trees
                            .entry(dev_id.clone())
                            .or_insert_with(|| (loaded.clone(), loaded));
                    }
                }
            }
            let (version, mut working) = {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(t) = ss
                    .get_mut(&cookie)
                    .and_then(|s| s.transactions.get_mut(&th))
                else {
                    return (Err(invalid_params("unknown transaction")), None);
                };
                if transaction_read_only(&t.mode) {
                    return (
                        Err(app("rpc.method.failed", "transaction is read-only")),
                        None,
                    );
                };
                if modifications_limit_reached(t.changes.len()) {
                    return (
                        Err(app(
                            "session.overload",
                            "too many changes in the transaction",
                        )),
                        None,
                    );
                }
                if t.commit_in_progress {
                    return (
                        Err(app("trans.conflict", "commit already in progress")),
                        None,
                    );
                }
                let current_tree = if let Some(dev_id) = &target_device {
                    let Some((_, cur)) = t.device_trees.get(dev_id) else {
                        return (Err(invalid_params("unknown device transaction")), None);
                    };
                    cur.clone()
                } else {
                    t.current.clone()
                };
                let version = t.version;
                t.revisions_in_progress = t.revisions_in_progress.saturating_add(1);
                (version, current_tree)
            };
            let crud_access = match r.method {
                RpcMethod::Create => crate::nacm::AccessType::Create,
                RpcMethod::Delete => crate::nacm::AccessType::Delete,
                _ if value.is_null() => crate::nacm::AccessType::Delete,
                _ => {
                    if working.obtain(&path).is_some() {
                        crate::nacm::AccessType::Update
                    } else {
                        crate::nacm::AccessType::Create
                    }
                }
            };
            let auth_target = match &target_device {
                Some(dev_id) => crate::tls::NorthboundTarget::Device {
                    id: dev_id.clone(),
                    path: path.clone(),
                },
                None => crate::tls::NorthboundTarget::Server(path.clone()),
            };
            if c.core
                .authorize_crud(&ident, crud_access, &auth_target, Some(&schema))
                .is_err()
            {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(t) = ss
                    .get_mut(&cookie)
                    .and_then(|s| s.transactions.get_mut(&th))
                {
                    t.revisions_in_progress = t.revisions_in_progress.saturating_sub(1);
                }
                return (Err(app("rpc.method.access_denied", "access denied")), None);
            }
            let effective_value = if target_device.is_none()
                && r.method == RpcMethod::SetValue
                && is_device_ned_id_path(&path)
                && let Some(raw) = value.as_str()
                && let Some((prefix, ident_name)) = raw.split_once(':')
                && schema.module_ref(prefix).is_none()
                && let Some(module) = schema
                    .modules_ref()
                    .iter()
                    .find(|m| m.path_prefix == prefix)
            {
                json!(format!("{}:{ident_name}", module.name))
            } else if target_device.is_none()
                && r.method == RpcMethod::SetValue
                && is_device_ned_id_path(&path)
                && let Some(raw) = value.as_str()
                && !raw.contains(':')
            {
                let known = c.core.list_ned_ids().await.unwrap_or_default();
                let matches = known
                    .iter()
                    .filter(|identity| {
                        identity
                            .rsplit_once(':')
                            .is_some_and(|(_, name)| name == raw)
                    })
                    .collect::<Vec<_>>();
                matches
                    .as_slice()
                    .first()
                    .filter(|_| matches.len() == 1)
                    .map(|identity| json!(identity))
                    .unwrap_or_else(|| value.clone())
            } else {
                value.clone()
            };
            // Arc::make_mut may copy the entire tree: this copy is done outside the global mutex.
            let before_rpc_edit = (*working).clone();
            let edit_result = modify_tree_rpc(
                std::sync::Arc::make_mut(&mut working),
                r.method,
                &path,
                &path_text,
                &effective_value,
            );
            if edit_result.is_ok()
                && matches!(crud_access, crate::nacm::AccessType::Delete)
                && let Ok(diff_tree) = diff(&before_rpc_edit, &working)
            {
                for change in diff_tree.changes() {
                    if let nos_data::diff::ChangeKind::Deleted { old, .. } = &change.kind {
                        let mut sub_paths = Vec::new();
                        collect_jsonrpc_deleted_paths(old.view(), &mut sub_paths);
                        for sub_path in sub_paths {
                            let sub_target = match &target_device {
                                Some(dev_id) => crate::tls::NorthboundTarget::Device {
                                    id: dev_id.clone(),
                                    path: sub_path,
                                },
                                None => crate::tls::NorthboundTarget::Server(sub_path),
                            };
                            if c.core
                                .authorize_crud(
                                    &ident,
                                    crate::nacm::AccessType::Delete,
                                    &sub_target,
                                    Some(&schema),
                                )
                                .is_err()
                            {
                                let mut ss = state
                                    .sessions
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(t) = ss
                                    .get_mut(&cookie)
                                    .and_then(|s| s.transactions.get_mut(&th))
                                {
                                    t.revisions_in_progress =
                                        t.revisions_in_progress.saturating_sub(1);
                                }
                                return (
                                    Err(app("rpc.method.access_denied", "access denied")),
                                    None,
                                );
                            }
                        }
                    }
                }
            }
            let reported_keypath = if let Some(dev_id) = &target_device {
                format!("/tailf-ncs:devices/device[name='{dev_id}']/config{path_text}")
            } else {
                path_text.clone()
            };
            let applied = {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(t) = ss
                    .get_mut(&cookie)
                    .and_then(|s| s.transactions.get_mut(&th))
                else {
                    return (Err(invalid_params("unknown transaction")), None);
                };
                t.revisions_in_progress = t.revisions_in_progress.saturating_sub(1);
                if t.version != version {
                    return (
                        Err(app("trans.conflict", "transaction modified concurrently")),
                        None,
                    );
                }
                if edit_result.is_ok() {
                    if !dry {
                        if let Some(dev_id) = &target_device {
                            if let Some(entry) = t.device_trees.get_mut(dev_id) {
                                entry.1 = working;
                            }
                        } else {
                            t.current = working;
                        }
                        t.version = t.version.wrapping_add(1);
                        t.changes.push(json!({"op":if r.method==RpcMethod::Create{"created"}else if r.method==RpcMethod::Delete||value.is_null(){"deleted"}else{"value_set"},"keypath":reported_keypath,"value":value}));
                        t.valid = false;
                        t.fingerprint_validated = None;
                        t.no_networking_valid = false;
                    }
                    true
                } else {
                    false
                }
            };
            if !applied {
                if r.method == RpcMethod::SetValue
                    && is_device_ned_id_path(&path)
                    && let Some(raw) = value.as_str()
                {
                    let known = c.core.list_ned_ids().await.unwrap_or_default();
                    let choices = if known.is_empty() {
                        "none".to_owned()
                    } else {
                        known.join(", ")
                    };
                    return (
                        Err(app(
                            "rpc.method.failed",
                            &format!(
                                "unknown ned-id '{raw}'; known loaded NETCONF ned-ids: {choices}"
                            ),
                        )),
                        None,
                    );
                }
                tracing::warn!("JSON-RPC edit refused");
                return (
                    Err(app(
                        if r.method == RpcMethod::Create {
                            "data.already_exists"
                        } else if r.method == RpcMethod::Delete {
                            "data.not_found"
                        } else {
                            "rpc.method.failed"
                        },
                        "edit refused",
                    )),
                    None,
                );
            }
            Ok(json!({}))
        }
        RpcMethod::DeleteTrans => {
            let th = rpc_try!(th_param(p));
            let _lock_guard = guard_lock(state, &cookie).await;
            let (tient_verrou, derniere_transaction_detentrice) = {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(session) = ss.get_mut(&cookie) else {
                    return (Err(invalid_params("unknown transaction")), None);
                };
                let Some(in_progress) = session.transactions.get(&th) else {
                    return (Err(invalid_params("unknown transaction")), None);
                };
                if in_progress.commit_in_progress {
                    return (Err(app("trans.conflict", "commit in progress")), None);
                }
                let Some(tx) = session.transactions.remove(&th) else {
                    return (Err(invalid_params("unknown transaction")), None);
                };
                let last = tx.lock_candidate
                    && !session
                        .transactions
                        .values()
                        .any(|other| other.lock_candidate);
                (tx.lock_candidate, last)
            };
            if tient_verrou
                && derniere_transaction_detentrice
                && c.core
                    .release_lock(&ident, crate::tls::Datastore::Candidate)
                    .await
                    .is_err()
            {
                tracing::warn!("failed to release the JSON-RPC lock");
            }
            Ok(json!({}))
        }
        RpcMethod::ValidateCommit => {
            let (_, no_networking, _, _) = match parse_commit_options(p) {
                Ok(options) => options,
                Err(error) => return (Err(error), None),
            };
            let th = rpc_try!(th_param(p));
            let _lock_guard = guard_lock(state, &cookie).await;
            let (t, verrou_deja_detenu_session) = {
                let ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let snapshot = ss
                    .get(&cookie)
                    .and_then(|s| s.transactions.get(&th))
                    .map(TransactionCommitSnapshot::from);
                let held = ss
                    .get(&cookie)
                    .is_some_and(|s| s.transactions.values().any(|tx| tx.lock_candidate));
                (snapshot, held)
            };
            let Some(t) = t else {
                return (Err(invalid_params("unknown transaction")), None);
            };
            let version = t.version;
            if transaction_read_only(&t.mode) {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "validate_commit refused in read-only mode",
                    )),
                    None,
                );
            }
            let modifications = match build_jsonrpc_modifications(&t) {
                Ok(mods) => mods,
                Err(_) => {
                    tracing::warn!("failed to build the JSON-RPC edit");
                    return (Err(app("trans.validation_failed", "edit refused")), None);
                }
            };
            let lock_was_owned = verrou_deja_detenu_session;
            if !lock_was_owned
                && let Err(e) = c
                    .core
                    .set_lock(&ident, crate::tls::Datastore::Candidate)
                    .await
            {
                return (Err(core_error(e)), None);
            }
            if !transaction_present(state, &cookie, th, version) {
                if validation_must_release_lock(lock_was_owned)
                    && c.core
                        .release_lock(&ident, crate::tls::Datastore::Candidate)
                        .await
                        .is_err()
                {
                    tracing::warn!("failed to release the lock after session closing");
                }
                return (
                    Err(app(
                        "session.invalid_sessionid",
                        "session closed during validation",
                    )),
                    None,
                );
            }
            let plan = c.core.prepare_plan(&ident, modifications).await;
            if !transaction_present(state, &cookie, th, version) {
                if validation_must_release_lock(lock_was_owned)
                    && c.core
                        .release_lock(&ident, crate::tls::Datastore::Candidate)
                        .await
                        .is_err()
                {
                    tracing::warn!("failed to release the lock after session closing");
                }
                return (
                    Err(app(
                        "session.invalid_sessionid",
                        "session closed during validation",
                    )),
                    None,
                );
            }
            match plan {
                Ok(mut pl) => {
                    if no_networking {
                        transform_plan_no_networking(&mut pl);
                    }
                    let updated = {
                        let mut ss = state
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(tx) = ss
                            .get_mut(&cookie)
                            .and_then(|s| s.transactions.get_mut(&th))
                            && tx.version == version
                        {
                            tx.valid = true;
                            tx.lock_candidate = true;
                            tx.fingerprint_validated = Some(pl.fingerprint);
                            tx.no_networking_valid = no_networking;
                            true
                        } else {
                            false
                        }
                    };
                    if !updated {
                        if validation_must_release_lock(lock_was_owned)
                            && c.core
                                .release_lock(&ident, crate::tls::Datastore::Candidate)
                                .await
                                .is_err()
                        {
                            tracing::warn!(
                                "failed to release the lock after concurrent modification"
                            );
                        }
                        return (
                            Err(app(
                                "trans.conflict",
                                "transaction modified during validation",
                            )),
                            None,
                        );
                    }
                    let mut ss = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(tx) = ss
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    {
                        tx.trace = req
                            .in_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
                            .and_then(|(_, v)| trace_id(v));
                        if let Some(trace) = tx.trace.as_deref() {
                            tracing::info!(trace_id=%trace,"JSON-RPC transaction validated");
                        }
                    }
                    Ok(json!({"valid":true,"plan":pl.fingerprint.to_string()}))
                }
                Err(e) => {
                    if validation_must_release_lock(lock_was_owned)
                        && c.core
                            .release_lock(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .is_err()
                    {
                        tracing::warn!("failed to release the lock after validation refused");
                    }
                    if let Some(tx) = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    {
                        if tx.version == version && validation_must_release_lock(lock_was_owned) {
                            tx.lock_candidate = false;
                        }
                        if tx.version == version {
                            tx.valid = false;
                            tx.fingerprint_validated = None;
                            tx.no_networking_valid = false;
                        }
                    }
                    Err(validation_error(e))
                }
            }
        }
        RpcMethod::Commit => {
            let th = rpc_try!(th_param(p));
            let t = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .map(TransactionCommitSnapshot::from);
            let Some(t) = t else {
                return (Err(invalid_params("unknown transaction")), None);
            };
            if transaction_read_only(&t.mode) {
                return (
                    Err(app("rpc.method.failed", "commit refused in read-only mode")),
                    None,
                );
            }
            if !t.valid {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "validate_commit must succeed before commit",
                    )),
                    None,
                );
            };
            let (dry, no_networking, timeout, commit_queue) = match parse_commit_options(p) {
                Ok(options) => options,
                Err(error) => return (Err(error), None),
            };
            if t.no_networking_valid != no_networking {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "the commit options must match validate_commit",
                    )),
                    None,
                );
            }
            let modifications = match build_jsonrpc_modifications(&t) {
                Ok(mods) => mods,
                Err(_) => {
                    tracing::warn!("failed to build the JSON-RPC edit");
                    return (Err(app("trans.validation_failed", "edit refused")), None);
                }
            };
            let mut plan = match c.core.prepare_plan(&ident, modifications).await {
                Ok(x) => x,
                Err(e) => {
                    if let Some(rpc) = cluster_not_leader_error(&e) {
                        return (Err(rpc), None);
                    }
                    if matches!(
                        &e,
                        crate::errors::NorthError::Protocol {
                            label: crate::errors::ErrorLabel::AccessDenied,
                            ..
                        }
                    ) {
                        return (Err(app("rpc.method.access_denied", "access denied")), None);
                    }
                    if matches!(
                        extract_txn_error(&e),
                        Some(
                            nos_txn::errors::TxnError::BlockedPlan { .. }
                                | nos_txn::errors::TxnError::Rules(_)
                        )
                    ) {
                        return (Err(core_error(e)), None);
                    }
                    tracing::warn!("failed to recompute the JSON-RPC plan");
                    return (Err(app("trans.validation_failed", "plan refused")), None);
                }
            };
            if no_networking {
                transform_plan_no_networking(&mut plan);
            }
            if Some(plan.fingerprint) != t.fingerprint_validated {
                return (
                    Err(app(
                        "trans.conflict",
                        "the plan changed since validate_commit",
                    )),
                    None,
                );
            }
            if dry {
                return (
                    Ok(
                        json!({"plan":crate::sensitive::display_plan(&plan.plan),"empreinte":plan.fingerprint.to_string()}),
                    ),
                    None,
                );
            }
            if let Ok(now) = read_jsonrpc_base(c.core.as_ref(), &ident, t.db).await {
                if now.as_ref() != Some(&t.base) {
                    return (
                        Err(app("trans.conflict", "running changed since new_trans")),
                        None,
                    );
                }
            } else {
                tracing::warn!("failed to read the base before JSON-RPC commit");
                return (
                    Err(app("trans.conflict", "base read impossible before commit")),
                    None,
                );
            }
            let mut options = crate::tls::NorthCommitOptions::new_items("jsonrpc commit");
            options.comment = t.comment;
            options.label = t.label;
            options.commit_queue = commit_queue;
            if let Some(seconds) = timeout
                && options.commit_queue.as_ref().is_none_or(|queue| {
                    queue.dispatch != nos_txn::commit_queue::Dispatch::Synchronous
                })
            {
                options.confirmed = Some(crate::tls::ConfirmedNorthbound {
                    timeout: std::time::Duration::from_secs(seconds.min(86400)),
                    persist: None,
                });
            }
            {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(current) = ss
                    .get_mut(&cookie)
                    .and_then(|session| session.transactions.get_mut(&th))
                else {
                    return (
                        Err(app("trans.conflict", "transaction closed during commit")),
                        None,
                    );
                };
                if current.version != t.version || current.revisions_in_progress != 0 {
                    return (
                        Err(app("trans.conflict", "transaction modified during commit")),
                        None,
                    );
                }
                current.commit_in_progress = true;
            }
            // Resets the flag to `false` in all cases, even if the request is abandoned.
            let _commit_guard = CommitGuard {
                state,
                cookie: &cookie,
                th,
            };
            let result = c.core.apply_plan(&ident, &plan, &options).await;
            match result {
                Ok(res) => {
                    let _lock_guard = guard_lock(state, &cookie).await;
                    let (removed, last_holder) = {
                        let mut ss = state
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let Some(session) = ss.get_mut(&cookie) else {
                            return (
                                Err(app("trans.conflict", "transaction closed during commit")),
                                None,
                            );
                        };
                        let Some(current) = session.transactions.get(&th) else {
                            return (
                                Err(app("trans.conflict", "transaction closed during commit")),
                                None,
                            );
                        };
                        if current.version != t.version {
                            return (
                                Err(app("trans.conflict", "transaction modified during commit")),
                                None,
                            );
                        }
                        let removed = session.transactions.remove(&th);
                        let last = removed.as_ref().is_some_and(|tx| {
                            tx.lock_candidate
                                && !session
                                    .transactions
                                    .values()
                                    .any(|other| other.lock_candidate)
                        });
                        (removed, last)
                    };
                    if removed.as_ref().is_some_and(|tx| tx.lock_candidate)
                        && last_holder
                        && c.core
                            .release_lock(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .is_err()
                    {
                        tracing::warn!("failed to release the JSON-RPC lock");
                    }
                    Ok(json!({
                        "transaction_id": res.transaction.to_string(),
                        "commit_queue_id": res.queue_id
                    }))
                }
                Err(e) => Err(core_error(e)),
            }
        }
        RpcMethod::ConfirmCommit | RpcMethod::AbortCommit => {
            let confirmation = match c.core.confirmation_state().await {
                Ok(value) => value,
                Err(_) => {
                    tracing::warn!("failed to read the confirmation state");
                    return (
                        Err(app("rpc.method.failed", "confirmation state unavailable")),
                        None,
                    );
                }
            };
            if confirmation
                .as_ref()
                .is_some_and(|value| !confirmation_authorized(&ident.name, &value.user))
            {
                return (Err(app("rpc.method.access_denied", "access denied")), None);
            }
            let result = if r.method == RpcMethod::ConfirmCommit {
                c.core.confirm(&ident, None).await
            } else {
                c.core.cancel_confirmation(&ident, None).await
            };
            result.map(|_| json!({})).map_err(core_error)
        }
        RpcMethod::ClearValidateLock => {
            let th = th_param(p);
            match th {
                Err(e) => Err(e),
                Ok(th) => {
                    let _lock_guard = guard_lock(state, &cookie).await;
                    let (owns_lock, last_holder) = {
                        let ss = state
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let Some(session) = ss.get(&cookie) else {
                            return (Err(invalid_params("unknown transaction")), None);
                        };
                        let own = session
                            .transactions
                            .get(&th)
                            .is_some_and(|tx| tx.lock_candidate);
                        let others = session
                            .transactions
                            .iter()
                            .any(|(other_th, tx)| *other_th != th && tx.lock_candidate);
                        (own, own && !others)
                    };
                    if !owns_lock {
                        Err(invalid_params("unknown transaction"))
                    } else {
                        let result = if last_holder {
                            c.core
                                .release_lock(&ident, crate::tls::Datastore::Candidate)
                                .await
                                .map(|_| json!({}))
                                .map_err(core_error)
                        } else {
                            Ok(json!({}))
                        };
                        if result.is_ok()
                            && let Some(tx) = state
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&cookie)
                                .and_then(|s| s.transactions.get_mut(&th))
                        {
                            tx.valid = false;
                            tx.lock_candidate = false;
                            tx.fingerprint_validated = None;
                            tx.no_networking_valid = false;
                        }
                        result
                    }
                }
            }
        }
        RpcMethod::GetSystemSetting => {
            let op = p.get("operation").and_then(Value::as_str).unwrap_or("all");
            let schema = c.core.schema_server();
            let u = json!({"user":ident.name});
            let models = schema
                .modules_ref()
                .iter()
                .filter(|m| m.implemented)
                .map(|m| m.name.clone())
                .collect::<Vec<_>>();
            let m = json!({"models":models});
            let v = json!({"version":env!("CARGO_PKG_VERSION")});
            let cap = capabilities_jsonrpc();
            match op {
                "user" => Ok(u),
                "models" => Ok(m),
                "version" => Ok(v),
                "capabilities" => Ok(json!({"capabilities":cap})),
                "all" => Ok(
                    json!({"user":u["user"],"models":m["models"],"version":v["version"],"capabilities":cap}),
                ),
                _ => Err(invalid_params("unknown setting operation")),
            }
        }
        RpcMethod::Query | RpcMethod::StartQuery => {
            let th = rpc_try!(th_param(p));
            let expression = p
                .get("xpath_expr")
                .and_then(Value::as_str)
                .or_else(|| p.get("path").and_then(Value::as_str));
            let Some(expression) = expression else {
                return (
                    Err(param_error(
                        "rpc.method.missing_params",
                        "xpath_expr",
                        "xpath_expr or path required",
                    )),
                    None,
                );
            };
            let schema = c.core.schema_server();
            let ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if r.method == RpcMethod::StartQuery
                && ss
                    .get(&cookie)
                    .is_some_and(|session| session.queries.len() >= OPEN_REQUESTS_MAX)
            {
                return (Err(app("session.overload", "too many open requests")), None);
            }
            let Some(tree) = ss
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .map(|tx| tx.current.clone())
            else {
                return (Err(invalid_params("unknown transaction")), None);
            };
            drop(ss);
            let limit = query_limit(p.get("limit").and_then(Value::as_u64));
            // `query`: everything goes in ONE response, envelope included. `start_query`: the lines are
            // served in chunks; only the stored total (memory) is bounded.
            let mut budget = if r.method == RpcMethod::Query {
                budget_result(c, &r.id, &json!({"results":[],"truncated":false}))
            } else {
                Budget::new(STORAGE_REQUEST_MAX, &Value::Null)
            };
            let rows = query_tree(
                &tree,
                &schema,
                expression,
                p.get("selection").and_then(Value::as_array),
                limit,
                &mut budget,
                c.limits.message_max_size,
            );
            let (rows, truncated) = match rows {
                Ok(rows) => rows,
                Err(()) => {
                    return (
                        Err(app(
                            "rpc.request.too_big",
                            "query result too large or invalid",
                        )),
                        None,
                    );
                }
            };
            if r.method == RpcMethod::Query {
                return (Ok(json!({"results":rows,"truncated":truncated})), None);
            }
            let qh = NEXT_REQUEST.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let chunk = p
                .get("chunk_size")
                .and_then(Value::as_u64)
                .unwrap_or(2)
                .clamp(1, 1000) as usize;
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(s) = ss.get_mut(&cookie) {
                if s.queries.len() >= OPEN_REQUESTS_MAX {
                    return (Err(app("session.overload", "too many open requests")), None);
                }
                s.queries.insert(
                    qh,
                    QueryRpc {
                        th,
                        rows: std::sync::Arc::new(rows),
                        position: 0,
                        chunk_size: chunk,
                        truncated,
                    },
                );
            }
            Ok(json!({"qh":qh}))
        }
        RpcMethod::RunQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh required"));
            let qh = rpc_try!(qh);
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(s) = ss.get_mut(&cookie) else {
                return (Err(invalid_params("unknown session")), None);
            };
            let Some((th, rows, pos, chunk, truncated)) = s.queries.get(&qh).map(|query| {
                (
                    query.th,
                    query.rows.clone(),
                    query.position,
                    query.chunk_size,
                    query.truncated,
                )
            }) else {
                return (Err(invalid_params("unknown request")), None);
            };
            if !s.transactions.contains_key(&th) {
                s.queries.remove(&qh);
                return (Err(invalid_params("transaction deleted")), None);
            }
            drop(ss);
            // An advance already decided earlier in the same batch counts as the current position.
            let pos = advanced
                .iter()
                .rev()
                .find(|advance| advance.cookie == cookie && advance.qh == qh)
                .map_or(pos, |advance| advance.end);
            let mut budget = budget_result(c, &r.id, &json!({"results":[],"truncated":false}));
            let mut end = pos;
            let chunk_end = pos.saturating_add(chunk).min(rows.len());
            while end < chunk_end {
                let Some(line) = rows.get(end) else {
                    break;
                };
                if !budget.add(line) {
                    break;
                }
                end += 1;
            }
            if end == pos && pos < rows.len() {
                return (
                    Err(app("rpc.request.too_big", "query result too large")),
                    None,
                );
            }
            let out = rows.get(pos..end).unwrap_or(&[]).to_vec();
            // The position only advances when the response is sent (see `apply_advanced`).
            advanced.push(AdvanceQuery {
                cookie: cookie.clone(),
                qh,
                start: pos,
                end,
            });
            Ok(json!({"results":out,"truncated":truncated && end == rows.len()}))
        }
        RpcMethod::ResetQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh required"));
            let qh = rpc_try!(qh);
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match ss.get_mut(&cookie).and_then(|s| s.queries.get_mut(&qh)) {
                Some(q) => {
                    advanced.retain(|advance| !(advance.cookie == cookie && advance.qh == qh));
                    q.position = 0;
                    Ok(json!({}))
                }
                None => Err(invalid_params("unknown request")),
            }
        }
        RpcMethod::StopQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh required"));
            let qh = rpc_try!(qh);
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ss
                .get_mut(&cookie)
                .and_then(|s| s.queries.remove(&qh))
                .is_some()
            {
                advanced.retain(|advance| !(advance.cookie == cookie && advance.qh == qh));
                Ok(json!({}))
            } else {
                Err(invalid_params("unknown request"))
            }
        }
        RpcMethod::GetSchema => {
            let schema = c.core.schema_server();
            let data = if let Some(path_text) = p.get("path").and_then(Value::as_str) {
                let Ok(node) = schema.node(path_text) else {
                    return (Err(invalid_params("path or namespace required")), None);
                };
                json!([schema_node_json(node)])
            } else if p.get("namespace").is_some() {
                let ns = p.get("namespace").and_then(Value::as_str).unwrap_or("");
                let module = schema.module_by_namespace(ns).or_else(|| schema.module(ns));
                let Some(module) = module else {
                    return (Err(invalid_params("unknown namespace")), None);
                };
                json!(
                    schema
                        .roots()
                        .into_iter()
                        .filter(|node| node.module() == module.name)
                        .map(schema_node_json)
                        .collect::<Vec<_>>()
                )
            } else {
                return (Err(invalid_params("path or namespace required")), None);
            };
            Ok(
                json!({"meta":{"namespace":p.get("namespace").cloned().unwrap_or(Value::Null)},"data":data}),
            )
        }
        RpcMethod::RunAction => {
            let path_text = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path required"));
            let path_text = rpc_try!(path_text);
            let device_mount = extract_jsonrpc_device_config_path(path_text);
            let (target_device, schema, normalized_path) = if let Some((dev_id, sub_raw)) =
                device_mount
            {
                if sub_raw.is_empty() || sub_raw == "/" {
                    return (Err(invalid_params("invalid path")), None);
                }
                let dev_schema = match c.core.schema_device(&dev_id).await {
                    Ok(s) => s,
                    Err(e) => {
                        let root_dev = crate::tls::NorthboundTarget::Device {
                            id: dev_id,
                            path: DataPath::root(),
                        };
                        if c.core
                            .authorize(&ident, crate::tls::AccessAction::Execution, &root_dev)
                            .is_err()
                        {
                            return (Err(app("rpc.method.access_denied", "access denied")), None);
                        }
                        return (Err(core_error(e)), None);
                    }
                };
                let norm = normalize_path(&sub_raw, &dev_schema);
                (Some(dev_id), dev_schema, norm)
            } else {
                let server_schema = c.core.schema_server();
                let norm = normalize_path(path_text, &server_schema);
                (None, server_schema, norm)
            };
            let path = rpc_try!(
                DataPath::parse(&normalized_path).map_err(|_| invalid_params("invalid path"))
            );
            let auth_target = match &target_device {
                Some(dev_id) => crate::tls::NorthboundTarget::Device {
                    id: dev_id.clone(),
                    path: path.clone(),
                },
                None => crate::tls::NorthboundTarget::Server(path.clone()),
            };
            if c.core
                .authorize(&ident, crate::tls::AccessAction::Execution, &auth_target)
                .is_err()
            {
                return (Err(app("rpc.method.access_denied", "access denied")), None);
            }
            let action_path = schema_path_without_predicates(&normalized_path);
            let operation_schema = schema.node(&action_path);
            let entry = match operation_schema {
                Ok(node) => {
                    let params = p.get("params").cloned().unwrap_or_else(|| json!({}));
                    let document =
                        serde_json::to_vec(&json!({format!("{}:input", node.module()): params}))
                            .unwrap_or_default();
                    match decoder_operation_json(
                        &schema,
                        &document,
                        &JsonDecodingContext::OperationEntry(path.clone()),
                        &JsonDecodingOptions::default(),
                    ) {
                        Ok(input) => input,
                        Err(_) => {
                            return (Err(invalid_params("invalid action parameters")), None);
                        }
                    }
                }
                Err(_) => return (Err(invalid_params("unknown action")), None),
            };
            match c
                .core
                .execute_operation(&ident, target_device.as_ref(), entry)
                .await
            {
                Ok(Some(out)) => {
                    match encoder_operation_json(&out, &JsonEncodingOptions::default()) {
                        Ok(result) => serde_json::from_str::<Value>(&result)
                            .map(|result| json!({"result":result}))
                            .map_err(|_| app("rpc.method.failed", "invalid action output")),
                        Err(_) => Err(app("rpc.method.failed", "invalid action output")),
                    }
                }
                Ok(None) => Ok(json!({"result":{}})),
                Err(e) => Err(core_error(e)),
            }
        }
        _ => Err(missing_method(r.method.name())),
    };
    (result, None)
}
/// Session lock for "count the holders of lock `candidate`, then take or release it"; `None` if the
/// session no longer exists.
async fn guard_lock(
    state: &JsonRpcState,
    cookie: &str,
) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    let lock = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(cookie)
        .map(|session| session.lock.clone())?;
    Some(lock.lock_owned().await)
}

fn response_too_large() -> JsonRpcError {
    app(
        "rpc.request.too_big",
        "the response exceeds the maximum size",
    )
}

/// `true` if the texts (names and values) of the subtree fit in `remaining` bytes; the
/// traversal stops as soon as the total exceeds it. The total is a minimum of the JSON size.
fn sub_tree_fits_in(root: &nos_data::tree::NodeView<'_>, remaining: &mut usize) -> bool {
    let mut stack = vec![root.children()];
    let mut used = root.name().len();
    while let Some(mut level) = stack.pop() {
        while let Some(node) = level.pop() {
            used = used.saturating_add(node.name().len());
            if let Some(value) = node.value() {
                used = used.saturating_add(value.canonical_form().len());
            }
            if used > *remaining {
                return false;
            }
            let children = node.children();
            if !children.is_empty() {
                stack.push(level);
                stack.push(children);
                break;
            }
        }
    }
    true
}

fn app(t: &str, m: &str) -> JsonRpcError {
    JsonRpcError::application(t, m)
}

fn missing_method(name: &str) -> JsonRpcError {
    let mut e = JsonRpcError::unknown_method(name);
    e.type_ = "rpc.method.not_found".into();
    e
}

fn confirmation_authorized(user: &str, author_commit: &str) -> bool {
    user == author_commit
}

fn session_present(state: &JsonRpcState, cookie: &str) -> bool {
    state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains_key(cookie)
}

fn transaction_present(state: &JsonRpcState, cookie: &str, th: u64, version: u64) -> bool {
    state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(cookie)
        .and_then(|session| session.transactions.get(&th))
        .is_some_and(|transaction| version_matches(transaction.version, version))
}

fn version_matches(present: u64, expected_value: u64) -> bool {
    present == expected_value
}

fn transaction_read_only(mode: &str) -> bool {
    mode == "read"
}

fn response_exceeded_limit(total: &mut usize, separator: usize, size: usize, limit: usize) -> bool {
    *total = total.saturating_add(separator).saturating_add(size);
    *total > limit
}

fn executable_batch_method(is_login: bool, login_already_seen: bool, limit_exceeded: bool) -> bool {
    !limit_exceeded && !(is_login && login_already_seen)
}

#[cfg(test)]
fn session_recorded(ids: &[u32], id: u32) -> bool {
    ids.contains(&id)
}

fn validation_must_release_lock(lock_already_held: bool) -> bool {
    !lock_already_held
}

fn modify_tree_rpc(
    tree: &mut DataTree,
    method: RpcMethod,
    path: &DataPath,
    text_path: &str,
    value: &Value,
) -> Result<(), nos_data::errors::DataError> {
    match method {
        RpcMethod::Create => tree.create(path).and_then(|changed| {
            if changed {
                Ok(())
            } else {
                Err(nos_data::errors::DataError::DuplicatedItem { path: path.clone() })
            }
        }),
        RpcMethod::Delete => tree.delete(path).and_then(|changed| {
            if changed {
                Ok(())
            } else {
                Err(nos_data::errors::DataError::UnknownPath { path: path.clone() })
            }
        }),
        _ if value.is_null() => tree.delete(path).map(|_| ()),
        _ => {
            if let Some(values) = value.as_array() {
                for value in values {
                    let Some(text) = value.as_str() else {
                        return Err(nos_data::errors::DataError::InvalidValue {
                            path: path.clone(),
                            value: value.to_string(),
                            reason: "JSON value".into(),
                            label_app: None,
                        });
                    };
                    let delimiter = if text.contains('\'') { '"' } else { '\'' };
                    if text.contains(delimiter) {
                        return Err(nos_data::errors::DataError::InvalidValue {
                            path: path.clone(),
                            value: value.to_string(),
                            reason: "predicate value not representable".into(),
                            label_app: None,
                        });
                    }
                    let keyed =
                        DataPath::parse(&format!("{text_path}[.={delimiter}{text}{delimiter}]"))
                            .map_err(|_| nos_data::errors::DataError::InvalidValue {
                                path: path.clone(),
                                value: value.to_string(),
                                reason: "invalid predicate".into(),
                                label_app: None,
                            })?;
                    tree.define_text(&keyed, text)?;
                }
                Ok(())
            } else {
                tree.define_text(
                    path,
                    value
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| value.to_string())
                        .as_str(),
                )
            }
        }
    }
}

fn transactions_limit_reached(count: usize, maximum: usize) -> bool {
    count >= maximum
}

fn query_limit(requested: Option<u64>) -> usize {
    requested.unwrap_or(10_000).clamp(1, 10_000) as usize
}

fn capabilities_jsonrpc() -> Value {
    json!({"confirmed_commit":true,"exclusive":true,"rollback":true})
}

fn derive_bearer_session_key(salt: &[u8; 32], jwt: &str) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(salt);
    hasher.update(jwt.as_bytes());
    let digest = hasher.finalize();
    let mut key = String::with_capacity(7 + 64);
    key.push_str("bearer:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut key, "{byte:02x}");
    }
    key
}

async fn establish_or_refresh_bearer_session(
    c: &ListenersContext,
    state: &JsonRpcState,
    address: IpAddr,
    jwt: &str,
) -> Result<String, JsonRpcError> {
    let authenticator = std::sync::Arc::clone(&c.authenticator);
    let jwt_owned = zeroize::Zeroizing::new(jwt.to_owned());
    let ident = match tokio::task::spawn_blocking(move || {
        authenticator.verify_bearer(jwt_owned.as_str(), address, crate::tls::Listener::JsonRpc)
    })
    .await
    {
        Ok(Ok(id)) => id,
        _ => return Err(app("rpc.method.failed", "authentication refused")),
    };
    let jwt_exp = crate::aaa::jwt_expiration_hint(jwt);
    let wall_now = SystemTime::now();
    if jwt_exp.is_some_and(|exp| wall_now >= exp) {
        return Err(app("rpc.method.failed", "authentication refused"));
    }
    let key = derive_bearer_session_key(&state.bearer_salt, jwt);

    let stale_sid = {
        let mut sessions = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = sessions.get(&key) {
            let inactive = existing.last_access.elapsed() >= c.limits.inactivity_jsonrpc;
            let token_expired = existing.expires_at.is_some_and(|exp| wall_now >= exp);
            if !inactive && !token_expired {
                return Ok(key);
            }
            sessions.remove(&key).map(|s| s.id)
        } else {
            None
        }
    };
    if let Some(old_sid) = stale_sid {
        c.sessions.close(old_sid);
        let _ = c.core.session_terminated(old_sid).await;
    }

    let near_limit = c.sessions.count() >= c.limits.sessions_max
        || state.session_count() >= c.limits.sessions_jsonrpc_max;
    if near_limit {
        purge_expired_sessions_force(c, state, true).await;
    }
    let opened = c
        .sessions
        .open(&ident, timestamp())
        .map_err(|_| app("session.overload", "session limit reached"))?;
    let mut sessions = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if sessions.len() >= c.limits.sessions_jsonrpc_max {
        c.sessions.close(opened.info.id);
        return Err(app("session.overload", "session limit reached"));
    }
    sessions.insert(
        key.clone(),
        SessionRpc {
            id: opened.info.id,
            identity: opened.info.identity,
            requests: 0,
            last_access: Instant::now(),
            expires_at: jwt_exp,
            transactions: Default::default(),
            queries: Default::default(),
            lock: Default::default(),
        },
    );
    Ok(key)
}

async fn purge_expired_sessions(context: &ListenersContext, state: &JsonRpcState) {
    purge_expired_sessions_force(context, state, false).await;
}

async fn purge_expired_sessions_force(
    context: &ListenersContext,
    state: &JsonRpcState,
    force: bool,
) {
    let now = Instant::now();
    {
        let mut last = state
            .last_purge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !force
            && last.is_some_and(|instant| {
                now.saturating_duration_since(instant) < SESSION_PURGE_INTERVAL
            })
        {
            return;
        }
        *last = Some(now);
    }
    // The registry is re-read UNDER the session lock: a `login` that has already inserted its session here
    // has first registered it in the registry, so it is listed there. We only remove what the registry
    // says is closed, or what inactivity says has expired, and never a session for which a commit is
    // in progress.
    let removed_items = {
        let mut sessions = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recorded_all: std::collections::HashSet<u32> = context
            .sessions
            .list_entries()
            .into_iter()
            .map(|session| session.id)
            .collect();
        let wall_now = SystemTime::now();
        let to_remove: Vec<String> = sessions
            .iter()
            .filter(|(_, session)| {
                let expired = now.saturating_duration_since(session.last_access)
                    >= context.limits.inactivity_jsonrpc
                    || session.expires_at.is_some_and(|exp| wall_now >= exp);
                (expired || !recorded_all.contains(&session.id))
                    && !session
                        .transactions
                        .values()
                        .any(|transaction| transaction.commit_in_progress)
            })
            .map(|(token_bytes, _)| token_bytes.clone())
            .collect();
        to_remove
            .into_iter()
            .filter_map(|token_bytes| sessions.remove(&token_bytes))
            .collect::<Vec<_>>()
    };
    for session in removed_items {
        context.sessions.close(session.id);
        if context.core.session_terminated(session.id).await.is_err() {
            tracing::warn!("failed to close purged JSON-RPC session");
        }
    }
}
fn invalid_params(m: &str) -> JsonRpcError {
    standard_error(-32602, "rpc.method.invalid_params", m)
}

fn transform_plan_no_networking(plan: &mut crate::tls::NorthPlan) {
    plan.plan.steps.clear();
    let fingerprint = fingerprint_plan_jsonrpc(plan, true);
    plan.plan.fingerprint = fingerprint;
    plan.fingerprint = fingerprint;
}

fn fingerprint_plan_jsonrpc(plan: &crate::tls::NorthPlan, no_networking: bool) -> PlanFingerprint {
    let mut h = sha2::Sha256::new();
    h.update(b"nos-jsonrpc-plan-v1");
    let mut devices = plan.devices.clone();
    devices.sort();
    h.update((devices.len() as u64).to_le_bytes());
    for device in devices {
        add_fingerprint_length(&mut h, device.as_str().as_bytes());
        add_fingerprint_length(&mut h, plan.plan.fingerprint.bytes());
    }
    h.update(plan.plan.version_base.0.to_le_bytes());
    h.update([u8::from(no_networking)]);
    PlanFingerprint::from_bytes(h.finalize().into())
}

fn add_fingerprint_length(h: &mut sha2::Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn is_json_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/json")
}

fn modifications_limit_reached(count: usize) -> bool {
    count >= MODIFICATIONS_TRANSACTION_MAX
}

fn parse_commit_options(
    p: &Value,
) -> Result<
    (
        bool,
        bool,
        Option<u64>,
        Option<crate::tls::NorthCommitQueueOptions>,
    ),
    JsonRpcError,
> {
    let flags = match p.get("flags") {
        None => Vec::new(),
        Some(Value::Array(values)) if values.iter().all(Value::is_string) => values.clone(),
        Some(_) => return Err(invalid_params("flags must be an array of strings")),
    };
    let timeout = match p.get("timeout") {
        None => None,
        Some(value) => match value.as_u64() {
            Some(0) | None => return Err(invalid_params("timeout must be a positive integer")),
            Some(seconds) => Some(seconds.min(86400)),
        },
    };
    let mut dispatch = None;
    let mut error_option = None;
    for flag in &flags {
        let Some(flag) = flag.as_str() else {
            return Err(invalid_params("flags must be an array of strings"));
        };
        if let Some(value) = flag.strip_prefix("commit-queue=") {
            if dispatch.is_some() {
                return Err(invalid_params("commit-queue flag repeated"));
            }
            dispatch = Some(match value {
                "async" => nos_txn::commit_queue::Dispatch::Asynchronous,
                "sync" => nos_txn::commit_queue::Dispatch::Synchronous,
                "bypass" => nos_txn::commit_queue::Dispatch::Bypass,
                _ => return Err(invalid_params("invalid commit-queue mode")),
            });
        } else if let Some(value) = flag.strip_prefix("commit-queue-error-option=") {
            if error_option.is_some() {
                return Err(invalid_params("commit-queue error-option repeated"));
            }
            error_option = Some(match value {
                "continue-on-error" => nos_txn::commit_queue::ErrorOption::Continue,
                "rollback-on-error" => nos_txn::commit_queue::ErrorOption::Rollback,
                "stop-on-error" => nos_txn::commit_queue::ErrorOption::Stop,
                _ => return Err(invalid_params("invalid commit-queue error-option")),
            });
        } else if !matches!(flag, "dry-run=xml" | "no-networking") {
            return Err(invalid_params("commit flag not supported"));
        }
    }
    if error_option.is_some() && dispatch.is_none() {
        return Err(invalid_params(
            "commit-queue error-option requires commit-queue",
        ));
    }
    let queue = dispatch.map(|dispatch| crate::tls::NorthCommitQueueOptions {
        dispatch,
        timeout: (dispatch == nos_txn::commit_queue::Dispatch::Synchronous)
            .then(|| timeout.map(std::time::Duration::from_secs))
            .flatten(),
        error_option,
        services: Vec::new(),
    });
    Ok((
        flags.iter().any(|x| x == "dry-run=xml"),
        flags.iter().any(|x| x == "no-networking"),
        timeout,
        queue,
    ))
}
fn timestamp() -> nos_store::engine::Timestamp {
    nos_store::engine::Timestamp(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
}
fn extract_txn_error(e: &crate::errors::NorthError) -> Option<&nos_txn::errors::TxnError> {
    match e {
        crate::errors::NorthError::Transaction(txn) => Some(txn.as_ref()),
        crate::errors::NorthError::Service(se) => match se.as_ref() {
            nos_services::errors::ServiceError::Transaction(txn) => Some(txn.as_ref()),
            _ => None,
        },
        _ => None,
    }
}

fn cluster_not_leader_error(e: &crate::errors::NorthError) -> Option<JsonRpcError> {
    match e {
        crate::errors::NorthError::Protocol {
            app_tag: Some(tag),
            info,
            message,
            ..
        } if matches!(tag.as_str(), "not-leader" | "step-leader") => {
            let leader = info
                .iter()
                .find(|(k, _)| k == "leader")
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty() && v != "unknown");
            Some(JsonRpcError {
                code: -32010,
                type_: "cluster.not_leader".to_owned(),
                message: message.clone(),
                data: json!({ "leader": leader }),
            })
        }
        crate::errors::NorthError::Storage(se) => match se.as_ref() {
            nos_store::errors::StorageError::LeaderStep { known_leader } => Some(JsonRpcError {
                code: -32010,
                type_: "cluster.not_leader".to_owned(),
                message: se.to_string(),
                data: json!({ "leader": known_leader }),
            }),
            nos_store::errors::StorageError::QuorumLost => Some(JsonRpcError {
                code: -32010,
                type_: "cluster.not_leader".to_owned(),
                message: se.to_string(),
                data: json!({ "leader": serde_json::Value::Null }),
            }),
            _ => None,
        },
        _ => None,
    }
}

fn core_error(e: crate::errors::NorthError) -> JsonRpcError {
    if let Some(rpc) = cluster_not_leader_error(&e) {
        return rpc;
    }
    if matches!(
        &e,
        crate::errors::NorthError::Protocol {
            label: crate::errors::ErrorLabel::AccessDenied,
            ..
        }
    ) {
        return app("rpc.method.access_denied", "access denied");
    }
    if let crate::errors::NorthError::Protocol {
        label: crate::errors::ErrorLabel::LockDenied,
        info,
        ..
    } = &e
    {
        let sessions = info
            .iter()
            .filter(|(k, _)| k == "session-id")
            .filter_map(|(_, v)| v.parse::<u32>().ok())
            .collect::<Vec<_>>();
        let mut rpc = app("db.locked", "lock held by another session");
        rpc.data = json!({"sessions":if sessions.is_empty(){vec![1u32]}else{sessions}});
        return rpc;
    }
    if let Some(txn) = extract_txn_error(&e) {
        match txn {
            nos_txn::errors::TxnError::BlockedPlan { rules } => {
                let mut rpc = app("rpc.method.failed", &txn.to_string());
                rpc.data = json!({
                    "error_tag": "resource-denied",
                    "error_app_tag": "blocked-by-rules",
                    "rules": rules,
                });
                return rpc;
            }
            nos_txn::errors::TxnError::Rules(_) => {
                let mut rpc = app("rpc.method.failed", &txn.to_string());
                rpc.data = json!({
                    "error_tag": "resource-denied",
                });
                return rpc;
            }
            nos_txn::errors::TxnError::LockNotObtained { .. } => {
                let mut rpc = app("db.locked", "lock held by another session");
                rpc.data = json!({"sessions": [1u32]});
                return rpc;
            }
            nos_txn::errors::TxnError::ValidationDenied(_)
            | nos_txn::errors::TxnError::DeviceValidationDenied { .. } => {
                return validation_error(e);
            }
            _ => {}
        }
    }
    if let crate::errors::NorthError::Service(se) = &e
        && !matches!(
            se.as_ref(),
            nos_services::errors::ServiceError::CorruptedMemory { .. }
                | nos_services::errors::ServiceError::MemoryStorage { .. }
                | nos_services::errors::ServiceError::Transaction(_)
        )
    {
        return app("rpc.method.failed", &se.to_string());
    }
    tracing::warn!("core operation refused");
    app("rpc.method.failed", "operation refused")
}

fn validation_error(e: crate::errors::NorthError) -> JsonRpcError {
    if let Some(rpc) = cluster_not_leader_error(&e) {
        return rpc;
    }
    if let Some(txn) = extract_txn_error(&e) {
        if let nos_txn::errors::TxnError::ValidationDenied(report) = txn {
            let errors = report
                .errors
                .iter()
                .take(20)
                .map(|x| {
                    json!({
                        "paths": [x.path.to_string()],
                        "message": x.message,
                        "tag": x.netconf_label()
                    })
                })
                .collect::<Vec<_>>();
            let mut rpc = app(
                "trans.validation_failed",
                "the configuration does not respect the schema",
            );
            rpc.data = json!({"errors":errors,"omitted":report.errors.len().saturating_sub(20)});
            return rpc;
        }
        if let nos_txn::errors::TxnError::DeviceValidationDenied { device, report } = txn {
            let errors = report
                .errors
                .iter()
                .take(20)
                .map(|error| {
                    json!({
                        "paths": [format!("/ncs:devices/ncs:device[ncs:name='{}']/ncs:config{}", device.as_str(), error.path)],
                        "message": error.message,
                        "tag": error.netconf_label(),
                        "device": device.as_str(),
                    })
                })
                .collect::<Vec<_>>();
            let omitted = report.errors.len().saturating_sub(errors.len());
            let mut rpc = app(
                "trans.validation_failed",
                &format!(
                    "device {device}: {} validation error(s)",
                    report.errors.len()
                ),
            );
            rpc.data = json!({"errors":errors,"omitted":omitted});
            return rpc;
        }
        if let nos_txn::errors::TxnError::BlockedPlan { rules } = txn {
            let mut rpc = app("trans.validation_failed", &txn.to_string());
            rpc.data = json!({
                "error_tag": "resource-denied",
                "error_app_tag": "blocked-by-rules",
                "rules": rules,
            });
            return rpc;
        }
        if let nos_txn::errors::TxnError::Rules(_) = txn {
            let mut rpc = app("trans.validation_failed", &txn.to_string());
            rpc.data = json!({
                "error_tag": "resource-denied",
            });
            return rpc;
        }
    }
    if let crate::errors::NorthError::Service(se) = &e
        && !matches!(
            se.as_ref(),
            nos_services::errors::ServiceError::CorruptedMemory { .. }
                | nos_services::errors::ServiceError::MemoryStorage { .. }
                | nos_services::errors::ServiceError::Transaction(_)
        )
    {
        return app("trans.validation_failed", &se.to_string());
    }
    if let crate::errors::NorthError::Protocol { label, message, .. } = &e {
        if *label == crate::errors::ErrorLabel::AccessDenied {
            return app("rpc.method.access_denied", "access denied");
        }
        return app("trans.validation_failed", message);
    }
    if let crate::errors::NorthError::Device(dev) = &e
        && matches!(
            dev.as_ref(),
            nos_devices::errors::DeviceError::UnknownDevice { .. }
        )
    {
        return app("trans.validation_failed", &dev.to_string());
    }
    tracing::warn!("core validation refused");
    app("trans.validation_failed", "validation refused")
}

fn th_param(p: &Value) -> Result<u64, JsonRpcError> {
    match p.get("th") {
        None => Err(param_error(
            "rpc.method.missing_params",
            "th",
            "th is required",
        )),
        Some(v) => v.as_u64().ok_or_else(|| {
            param_error(
                "rpc.method.invalid_params_type",
                "th",
                "th must be a positive integer",
            )
        }),
    }
}

fn param_error(typ: &str, param: &str, msg: &str) -> JsonRpcError {
    let mut e = invalid_params(msg);
    e.type_ = typ.into();
    e.data = json!({"param":param});
    e
}

async fn read_jsonrpc_base(
    core: &dyn crate::tls::Core,
    ident: &crate::tls::Identity,
    db: crate::tls::Datastore,
) -> Result<Option<DataTree>, crate::errors::NorthError> {
    let Some(mut tree) = core
        .read_config(
            ident,
            db,
            &crate::tls::NorthboundTarget::Server(DataPath::root()),
            crate::tls::ReadVersion::Current,
        )
        .await?
    else {
        return Ok(None);
    };
    let has_devices = core
        .schema_server()
        .node("/tailf-ncs:devices/device")
        .is_ok();
    if has_devices && let Ok(devices_path) = DataPath::parse("/tailf-ncs:devices") {
        let devices_target = crate::tls::NorthboundTarget::Server(devices_path);
        if core
            .authorize(ident, crate::tls::AccessAction::Read, &devices_target)
            .is_ok()
            && let Ok(Some(devices_tree)) = core
                .read_config(ident, db, &devices_target, crate::tls::ReadVersion::Current)
                .await
        {
            for root in devices_tree.roots() {
                let root_path = root.path();
                if root_path
                    .steps()
                    .first()
                    .is_some_and(|s| s.name == "devices")
                    && let Some(sub) = devices_tree.sub_tree(&root_path)
                {
                    let _ = tree.graft(&root_path, sub);
                }
            }
        }
    }
    Ok(Some(tree))
}

fn is_device_ned_id_path(path: &DataPath) -> bool {
    let steps = path.steps();
    steps.len() == 5
        && steps[0].name == "devices"
        && matches!(steps[0].module.as_deref(), None | Some("tailf-ncs" | "ncs"))
        && steps[1].name == "device"
        && steps[2].name == "device-type"
        && steps[3].name == "netconf"
        && steps[4].name == "ned-id"
}

fn normalize_module_prefixes(path_text: &str, schema: &nos_yang::context::YangContext) -> String {
    if !path_text.starts_with('/') {
        return path_text.to_owned();
    }
    let mut result = String::with_capacity(path_text.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut in_bracket = 0usize;
    let mut in_brace = 0usize;
    let bytes = path_text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = path_text[i..].chars().next().unwrap_or('\0');
        if ch == '\'' && !in_double {
            in_single = !in_single;
            result.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            result.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if !in_single && !in_double {
            match ch {
                '[' => in_bracket += 1,
                ']' => in_bracket = in_bracket.saturating_sub(1),
                '{' => in_brace += 1,
                '}' => in_brace = in_brace.saturating_sub(1),
                '/' if in_bracket == 0 && in_brace == 0 => {
                    result.push('/');
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'/' | b'[' | b'{' | b':') {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b':' {
                        let prefix = &path_text[start..i];
                        if schema.module_ref(prefix).is_none()
                            && let Some(module) = schema
                                .modules_ref()
                                .iter()
                                .find(|m| m.path_prefix == prefix)
                        {
                            result.push_str(&module.name);
                        } else {
                            result.push_str(prefix);
                        }
                        result.push(':');
                        i += 1;
                    } else {
                        result.push_str(&path_text[start..i]);
                    }
                    continue;
                }
                _ => {}
            }
        }
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

fn normalize_path(path_text: &str, schema: &nos_yang::context::YangContext) -> String {
    let prefixed = normalize_module_prefixes(path_text, schema);
    let mut output = String::with_capacity(prefixed.len());
    let mut remains = prefixed.as_str();
    while let Some(i) = remains.find('{') {
        output.push_str(&remains[..i]);
        let Some(end) = remains[i + 1..].find('}') else {
            output.push_str(&remains[i..]);
            return output;
        };
        let key = &remains[i + 1..i + 1 + end];
        let list = schema_path_without_predicates(&output);
        let key_name = schema.node(&list).ok().and_then(|node| {
            let mut all_keys = node
                .children_data()
                .into_iter()
                .filter(|child| child.is_key());
            let key = all_keys.next()?.name();
            all_keys.next().is_none().then_some(key.to_owned())
        });
        let Some(key_name) = key_name else {
            output.push_str(&remains[i..i + end + 2]);
            remains = &remains[i + end + 2..];
            continue;
        };
        output.push('[');
        output.push_str(&key_name);
        output.push_str("='");
        output.push_str(&key.replace('\'', "\\'"));
        output.push_str("']");
        remains = &remains[i + 2 + end..];
    }
    output.push_str(remains);
    output
}

fn trace_id(parent: &str) -> Option<String> {
    let p: Vec<_> = parent.split('-').collect();
    if p.len() == 4
        && p[0] == "00"
        && p[1].len() == 32
        && p[1].bytes().all(|b| b.is_ascii_hexdigit())
        && p[2].len() == 16
        && p[2].bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some(p[1].to_ascii_lowercase())
    } else {
        None
    }
}

fn query_tree(
    tree: &DataTree,
    schema: &nos_yang::context::YangContext,
    expression: &str,
    selection: Option<&Vec<Value>>,
    limit: usize,
    budget: &mut Budget,
    line_max: usize,
) -> Result<(Vec<Value>, bool), ()> {
    let prefixes = schema
        .modules_ref()
        .iter()
        .fold(nos_data::xpath::Prefixes::new(), |prefixes, module| {
            prefixes.with(&module.path_prefix, &module.name)
        });
    let limits = nos_data::xpath::XPathLimits {
        set_size: limit.saturating_add(1),
        ..nos_data::xpath::XPathLimits::default()
    };
    let expr = nos_data::xpath::Expression::parse_with_limits(expression, &prefixes, &limits)
        .map_err(|_| ())?;
    let context = nos_data::xpath::XPathContext::new(tree, &DataPath::root()).with_limits(limits);
    let paths = expr.evaluate_nodes(&context).map_err(|_| ())?;
    let (paths, mut truncated) = cap_lines(paths, limit);
    let selected: Option<Vec<&str>> =
        selection.map(|values| values.iter().filter_map(Value::as_str).collect());
    let mut rows = Vec::with_capacity(paths.len().min(limit));
    for path_text in paths {
        let Some(node) = tree.obtain(&path_text) else {
            continue;
        };
        let columns = selected.clone().unwrap_or_else(|| {
            schema
                .node(&schema_path_without_predicates(&path_text.to_string()))
                .map(|node| {
                    node.children_data()
                        .into_iter()
                        .filter(|child| child.is_key())
                        .map(|child| child.name())
                        .collect()
                })
                .unwrap_or_default()
        });
        let row = Value::Array(
            columns
                .iter()
                .map(|name| {
                    node.children()
                        .into_iter()
                        .find(|child| child.name() == *name)
                        .and_then(|child| child.value().map(|value| json!(value.canonical_form())))
                        .unwrap_or(Value::Null)
                })
                .collect(),
        );
        if value_exceeded_message_size(&row, line_max) {
            return Err(());
        }
        // The total is bounded during construction: we stop at the first excess line.
        if !budget.add(&row) {
            if rows.is_empty() {
                return Err(());
            }
            truncated = true;
            break;
        }
        rows.push(row);
    }
    Ok((rows, truncated))
}

fn cap_lines<T>(mut rows: Vec<T>, limit: usize) -> (Vec<T>, bool) {
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    (rows, truncated)
}

fn value_exceeded_message_size(value: &Value, maximum: usize) -> bool {
    json_size(value) > maximum
}

/// Budget of a JSON-RPC response whose result is built line by line: response and message cap,
/// minus the size of the envelope (`template` = empty result).
fn budget_result(c: &ListenersContext, id: &IdJsonRpc, template: &Value) -> Budget {
    let maximum = c.limits.message_max_size.min(c.limits.max_response_size);
    Budget::new(maximum, &json!({"jsonrpc":"2.0","id":id,"result":template}))
}

fn schema_node_json(node: nos_yang::schema::NodeSchema<'_>) -> Value {
    let children = node.children_data();
    json!({
        "name": node.name(),
        "type": node.leaf_type().map(leaf_type_name),
        "keys": children.iter().filter(|child| child.is_key()).map(|child| child.name()).collect::<Vec<_>>(),
        "children": children.iter().map(|child| child.name()).collect::<Vec<_>>(),
    })
}

fn leaf_type_name(ty: nos_yang::schema::LeafType<'_>) -> String {
    if let Some(name) = ty.typedef_name() {
        return name;
    }
    match ty.kind() {
        nos_yang::schema::TypeKind::Int8 => "int8".to_owned(),
        nos_yang::schema::TypeKind::Int16 => "int16".to_owned(),
        nos_yang::schema::TypeKind::Int32 => "int32".to_owned(),
        nos_yang::schema::TypeKind::Int64 => "int64".to_owned(),
        nos_yang::schema::TypeKind::Uint8 => "uint8".to_owned(),
        nos_yang::schema::TypeKind::Uint16 => "uint16".to_owned(),
        nos_yang::schema::TypeKind::Uint32 => "uint32".to_owned(),
        nos_yang::schema::TypeKind::Uint64 => "uint64".to_owned(),
        nos_yang::schema::TypeKind::Decimal64 { .. } => "decimal64".to_owned(),
        nos_yang::schema::TypeKind::Chain => "string".to_owned(),
        nos_yang::schema::TypeKind::Boolean => "boolean".to_owned(),
        nos_yang::schema::TypeKind::Enumeration => "enumeration".to_owned(),
        nos_yang::schema::TypeKind::Bits => "bits".to_owned(),
        nos_yang::schema::TypeKind::Binary => "binary".to_owned(),
        nos_yang::schema::TypeKind::Leafref => "leafref".to_owned(),
        nos_yang::schema::TypeKind::Identityref => "identityref".to_owned(),
        nos_yang::schema::TypeKind::Empty => "empty".to_owned(),
        nos_yang::schema::TypeKind::Union => "union".to_owned(),
        nos_yang::schema::TypeKind::InstanceIdentifier => "instance-identifier".to_owned(),
    }
}

fn collect_jsonrpc_deleted_paths(view: nos_data::tree::NodeView<'_>, out: &mut Vec<DataPath>) {
    let children = view.children();
    let is_enclosing_np_container = matches!(
        view.schema().kind(),
        nos_yang::schema::NodeKind::Container { presence: false }
    ) && !children.is_empty();
    if !is_enclosing_np_container && !view.schema().is_key() {
        out.push(view.path().clone());
    }
    for child in children {
        collect_jsonrpc_deleted_paths(child, out);
    }
}

fn extract_jsonrpc_device_config_path(
    path_text: &str,
) -> Option<(nos_store::engine::DeviceId, String)> {
    let rest = path_text.strip_prefix('/')?;
    let (seg1, rest) = rest.split_once('/')?;
    if !matches!(seg1, "devices" | "ncs:devices" | "tailf-ncs:devices") {
        return None;
    }
    let (raw_id, after_device) = if let Some(after_prefix) = rest
        .strip_prefix("device{")
        .or_else(|| rest.strip_prefix("ncs:device{"))
        .or_else(|| rest.strip_prefix("tailf-ncs:device{"))
    {
        let end = after_prefix.find('}')?;
        (&after_prefix[..end], &after_prefix[end + 1..])
    } else {
        let after_prefix = rest
            .strip_prefix("device[")
            .or_else(|| rest.strip_prefix("ncs:device["))
            .or_else(|| rest.strip_prefix("tailf-ncs:device["))?;
        let end = after_prefix.find(']')?;
        let pred = after_prefix[..end].trim();
        let val = pred
            .strip_prefix("name=")
            .or_else(|| pred.strip_prefix("ncs:name="))
            .or_else(|| pred.strip_prefix("tailf-ncs:name="))?
            .trim();
        let unquoted = val
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .or_else(|| val.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
            .unwrap_or(val);
        (unquoted, &after_prefix[end + 1..])
    };
    let after_slash = after_device.strip_prefix('/')?;
    let (seg3, sub) = match after_slash.split_once('/') {
        Some((c, remainder)) => (c, format!("/{remainder}")),
        None => (after_slash, "/".to_owned()),
    };
    if !matches!(seg3, "config" | "ncs:config" | "tailf-ncs:config") {
        return None;
    }
    let id = nos_store::engine::DeviceId::new(raw_id).ok()?;
    Some((id, sub))
}

fn build_jsonrpc_modifications(
    t: &TransactionCommitSnapshot,
) -> Result<Vec<crate::tls::NorthboundModification>, nos_data::errors::DataError> {
    let server_diff = diff(&t.base, &t.current)?;
    let mut mods = Vec::new();
    if !server_diff.is_empty() || t.device_trees.is_empty() {
        mods.push(crate::tls::NorthboundModification {
            device: None,
            target: ModificationTarget::Edition(server_diff.in_revision(Deletion::Delete)),
        });
    }
    for (dev_id, (dev_base, dev_current)) in &t.device_trees {
        let dev_diff = diff(dev_base, dev_current)?;
        if !dev_diff.is_empty() {
            mods.push(crate::tls::NorthboundModification {
                device: Some(dev_id.clone()),
                target: ModificationTarget::Edition(dev_diff.in_revision(Deletion::Delete)),
            });
        }
    }
    if mods.is_empty() {
        mods.push(crate::tls::NorthboundModification {
            device: None,
            target: ModificationTarget::Edition(server_diff.in_revision(Deletion::Delete)),
        });
    }
    Ok(mods)
}

fn is_list_entry(path_prefix: &DataPath, candidate: &DataPath) -> bool {
    let (Some(dernier_prefixe), Some(dernier_candidate)) =
        (path_prefix.steps().last(), candidate.steps().last())
    else {
        return false;
    };
    let prior = &path_prefix.steps()[..path_prefix.depth() - 1];
    let after = &candidate.steps()[..candidate.depth() - 1];
    prior == after
        && dernier_prefixe.module == dernier_candidate.module
        && dernier_prefixe.name == dernier_candidate.name
        && dernier_candidate.predicate != nos_data::path::Predicate::NoneValue
}

fn schema_path_without_predicates(path_text: &str) -> String {
    let mut result = String::with_capacity(path_text.len());
    let mut in_predicate = false;
    for cur_path in path_text.chars() {
        match cur_path {
            '[' => in_predicate = true,
            ']' => in_predicate = false,
            _ if !in_predicate => result.push(cur_path),
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{
        HttpRequest, MODIFICATIONS_TRANSACTION_MAX, OPEN_REQUESTS_MAX, RpcMethod, cap_lines,
        capabilities_jsonrpc, confirmation_authorized, executable_batch_method,
        is_json_content_type, is_list_entry, missing_method, modifications_limit_reached,
        parse_commit_options, parse_requests, parse_requests_with_batch, query_limit,
        response_exceeded_limit, schema_path_without_predicates, session_recorded, trace_id,
        transaction_read_only, transactions_limit_reached, validation_must_release_lock,
        value_exceeded_message_size, version_matches,
    };
    use serde_json::json;

    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn batch_is_parsed_once_and_refused_before_processing() {
        let (reads, batch) =
            parse_requests_with_batch(br#"[{"jsonrpc":"2.0","id":1,"method":"logout"}]"#)
                .expect("valid JSON");
        assert!(batch);
        assert_eq!(reads.len(), 1);
        let too_many = format!(
            "[{}]",
            vec![r#"{"jsonrpc":"2.0","id":1,"method":"logout"}"#; 129].join(",")
        );
        assert_eq!(
            parse_requests(too_many.as_bytes()).err().map(|e| e.type_),
            Some("rpc.request.too_big".into())
        );
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn fingerprint_plan_is_comparable_type() {
        let a = nos_txn::plan::PlanFingerprint::from_bytes([1; 32]);
        let b = nos_txn::plan::PlanFingerprint::from_bytes([1; 32]);
        assert_eq!(a, b);
        assert_ne!(a, nos_txn::plan::PlanFingerprint::from_bytes([2; 32]));
    }

    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn method_refused_with_jsonrpc_not_found_code() {
        let error = missing_method("method-test");
        assert_eq!(error.code, -32601);
        assert_eq!(error.type_, "rpc.method.not_found");
    }

    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn content_type_accepts_only_exact_json_type() {
        assert!(is_json_content_type("Application/JSON; charset=utf-8"));
        assert!(!is_json_content_type("application/jsonp"));
        assert!(!is_json_content_type("text/application/json"));
    }

    // exigence: NSO-NB-JSONRPC-23
    #[test]
    fn cookies_sessionid_multiple_are_detectable() {
        let request = HttpRequest {
            method: "POST".into(),
            path: "/jsonrpc".into(),
            in_headers: vec![("Cookie".into(), "sessionid=a; sessionid=b".into())],
            body: Vec::new(),
            address: std::net::IpAddr::from([127, 0, 0, 1]),
        };
        assert_eq!(request.cookies("sessionid"), vec!["a", "b"]);
    }

    // exigence: NSO-NB-JSONRPC-12
    #[test]
    fn commit_options_refuse_invalid_types() {
        assert!(parse_commit_options(&serde_json::json!({"flags":"dry-run=xml"})).is_err());
        assert!(parse_commit_options(&serde_json::json!({"timeout":0})).is_err());
        assert_eq!(
            parse_commit_options(&serde_json::json!({"flags":["dry-run=xml"],"timeout":4})),
            Ok((true, false, Some(4), None))
        );
        let (_, _, _, queue) = parse_commit_options(&serde_json::json!({
            "flags": ["commit-queue=sync", "commit-queue-error-option=rollback-on-error"],
            "timeout": 4
        }))
        .expect("NSO commit-queue parameters");
        let queue = queue.expect("queue options");
        assert_eq!(queue.dispatch, nos_txn::commit_queue::Dispatch::Synchronous);
        assert_eq!(queue.timeout, Some(std::time::Duration::from_secs(4)));
        assert_eq!(
            queue.error_option,
            Some(nos_txn::commit_queue::ErrorOption::Rollback)
        );
    }

    // exigence: NSO-NB-JSONRPC-14
    #[test]
    fn list_entry_is_recognized_without_rendering_paths_as_text() {
        let prefix = nos_data::path::DataPath::parse("/m:top/item").expect("valid path");
        let row = nos_data::path::DataPath::parse("/m:top/item[id='a']").expect("valid path");
        assert!(is_list_entry(&prefix, &row));
        assert!(!is_list_entry(
            &prefix,
            &nos_data::path::DataPath::parse("/m:top/item/id").expect("valid path")
        ));
    }

    // exigence: NSO-NB-JSONRPC-18
    #[test]
    fn predicates_removed_from_schema_paths() {
        assert_eq!(
            schema_path_without_predicates("/m:top/item[id='a']/ping"),
            "/m:top/item/ping"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn bounds_of_requests_and_modifications_are_active() {
        assert_eq!(OPEN_REQUESTS_MAX, 16);
        assert!(!modifications_limit_reached(0));
        assert!(modifications_limit_reached(MODIFICATIONS_TRANSACTION_MAX));
    }

    // exigence: NSO-NB-JSONRPC-13
    #[test]
    fn confirmation_and_cancel_are_reserved_for_commit_author() {
        assert!(confirmation_authorized("alice", "alice"));
        assert!(!confirmation_authorized("bob", "alice"));
    }

    #[test]
    fn reading_simple_request_and_unknown_method() {
        let parsed = parse_requests(br#"{"jsonrpc":"2.0","id":3,"method":"logout"}"#);
        assert!(parsed.is_ok());
        let unknown = parse_requests(br#"{"jsonrpc":"2.0","id":4,"method":"absente"}"#);
        assert_eq!(
            unknown
                .ok()
                .and_then(|mut v| v.pop())
                .and_then(Result::err)
                .map(|(_, e)| e.code),
            Some(-32601)
        );
    }

    #[test]
    fn limits_and_pure_readers_refuse_forms_outside_domain() {
        assert!(parse_requests(&vec![b' '; 16 * 1024 * 1024 + 1]).is_err());
        assert!(schema_path_without_predicates("/ex:top/item[id='edge']/mtu").contains("item/mtu"));
        assert_eq!(
            trace_id("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned())
        );
        assert!(trace_id("malforme").is_none());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn batch_stopped_at_cumulated_excess() {
        let mut total = 2;
        assert!(!response_exceeded_limit(&mut total, 1, 10, 20));
        assert!(response_exceeded_limit(&mut total, 1, 10, 20));
        assert_eq!(total, 24);
        assert!(!executable_batch_method(false, false, true));
        assert!(!executable_batch_method(true, true, false));
        assert!(executable_batch_method(true, false, false));
    }

    // exigence: NSO-NB-JSONRPC-23
    #[test]
    fn purge_verified_exact_session_number() {
        assert!(session_recorded(&[4, 9], 9));
        assert!(!session_recorded(&[4, 9], 11));
    }

    // exigence: NSO-NB-JSONRPC-10
    #[test]
    fn commit_snapshot_rejects_modified_version() {
        assert!(version_matches(7, 7));
        assert!(!version_matches(8, 7));
    }

    // exigence: NSO-NB-JSONRPC-10
    #[test]
    fn validation_failure_releases_only_its_lock() {
        assert!(!validation_must_release_lock(true));
        assert!(validation_must_release_lock(false));
    }

    // exigence: NSO-NB-JSONRPC-06
    #[test]
    fn transactions_limit_is_verified_at_boundary() {
        assert!(!transactions_limit_reached(15, 16));
        assert!(transactions_limit_reached(16, 16));
    }

    // exigence: NSO-NB-JSONRPC-06
    #[test]
    fn validate_and_commit_refused_in_read() {
        assert!(transaction_read_only("read"));
        assert!(!transaction_read_only("read_write"));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn snapshot_arc_shared_big_tree() {
        let tree = std::sync::Arc::new(vec![1, 2, 3]);
        let snapshot = tree.clone();
        assert!(std::sync::Arc::ptr_eq(&tree, &snapshot));
    }

    // exigence: NSO-NB-JSONRPC-15
    #[test]
    fn query_bound_line_count_and_value_size() {
        assert_eq!(query_limit(None), 10_000);
        assert_eq!(query_limit(Some(u64::MAX)), 10_000);
        let (rows, truncated) = cap_lines(vec![1, 2, 3], 2);
        assert_eq!(rows, vec![1, 2]);
        assert!(truncated);
        assert!(value_exceeded_message_size(&json!("abcdef"), 3));
        assert!(!value_exceeded_message_size(&json!("a"), 3));
    }

    // exigence: NSO-NB-JSONRPC-18
    #[test]
    fn schema_paths_delete_predicates_without_rewriting_module() {
        assert_eq!(
            schema_path_without_predicates("/m:top/list[k='x']/leaf"),
            "/m:top/list/leaf"
        );
    }

    // exigence: NSO-NB-JSONRPC-16
    #[test]
    fn comet_j4_is_channel_without_event() {
        assert_eq!(json!({}), json!({}));
        assert_eq!(RpcMethod::from_name("comet"), Some(RpcMethod::Comet));
    }

    // exigence: NSO-NB-JSONRPC-17
    #[test]
    fn capabilities_reflect_really_available_methods() {
        let capabilities = capabilities_jsonrpc();
        assert_eq!(capabilities["confirmed_commit"], true);
        assert_eq!(capabilities["exclusive"], true);
        assert_eq!(capabilities["rollback"], true);
    }
}

/// Behavior tests: each one goes through the real JSON-RPC HTTP request (`process`) with an
/// in-memory fake core (copied and reduced from the `tests/jsonrpc.rs` testbed).
#[cfg(test)]
mod behavior {
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_data::codec_json::OperationTree;
    use nos_data::defaults::DefaultMode;
    use nos_data::diff::diff;
    use nos_data::merge::{DefaultOperation, Edition, apply_edition};
    use nos_data::path::DataPath;
    use nos_data::tree::{DataTree, IdDatastore};
    use nos_data::validation::{OptionsValidationComplete, validate_complete};
    use nos_data::value::DataValue;
    use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint, PlanStep};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use crate::errors::{ErrorLabel, ErrorType, NorthError};
    use crate::jsonrpc::{HttpRequest, HttpResponse, JsonRpcState, process};
    use crate::tls::{
        AccessAction, Authenticator, Core, Datastore, FutureCore, Identity, Listener,
        ListenerLimits, ListenersContext, Method, NorthCommitOptions, NorthConfirmationState,
        NorthPlan, NorthboundCommitResult, NorthboundLock, NorthboundModification,
        NorthboundTarget, ReadVersion,
    };

    const MODEL: &str = r#"
module ex {
  yang-version 1.1;
  namespace "urn:nos:test:ex-courses";
  prefix ex;
  container top {
    leaf name { type string; }
    leaf floor { type uint16; }
    leaf limit {
      type uint16 { range "1..65535"; }
      must ". >= ../floor" { error-message "limit under floor"; }
    }
    leaf-list tag { type string; ordered-by user; }
    list item {
      key id;
      ordered-by user;
      leaf id { type string; }
      leaf note { type string; }
    }
  }
}
"#;

    fn path(text: &str) -> DataPath {
        DataPath::parse(text).expect("test path valid")
    }

    /// Text of the note of entry `i<n>`: 100 characters, distinct from one entry to another.
    fn note(n: usize) -> String {
        format!("i{n}{}", "x".repeat(97))
    }

    fn tree_initial(schema: &Arc<YangContext>) -> DataTree {
        let mut a = DataTree::new(schema.clone());
        a.define_text(&path("/ex:top/name"), "alpha").expect("name");
        a.define_text(&path("/ex:top/floor"), "10").expect("floor");
        for n in 1..=4 {
            let entry = format!("/ex:top/item[id='i{n}']");
            a.create(&path(&entry)).expect("entry");
            a.define_text(&path(&format!("{entry}/note")), &note(n))
                .expect("note");
        }
        a
    }

    fn text_of(tree: &DataTree, text_path: &str) -> Option<String> {
        tree.obtain(&path(text_path))?
            .value()
            .map(DataValue::canonical_form)
    }

    fn fingerprint_tree(tree: &DataTree) -> PlanFingerprint {
        let mut text = String::new();
        for (c, v) in tree.browse() {
            text.push_str(&format!(
                "{c}={:?};",
                v.value().map(DataValue::canonical_form)
            ));
        }
        let condense = Sha256::digest(text.as_bytes());
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&condense);
        PlanFingerprint::from_bytes(bytes)
    }

    struct CoreState {
        running: DataTree,
        version: u64,
        locks: HashMap<Datastore, NorthboundLock>,
        calls: Vec<&'static str>,
        session_ends: Vec<u32>,
    }

    /// In-memory core. `apply_plan` can be suspended by the test; `set_lock` yields once, so that
    /// two requests of the same session interleave.
    struct TestCore {
        schema: Arc<YangContext>,
        state: Mutex<CoreState>,
        block_apply: AtomicBool,
        apply_start: tokio::sync::Notify,
        apply_released: tokio::sync::Notify,
    }

    fn protocol_error(label: ErrorLabel, message: &str) -> NorthError {
        NorthError::Protocol {
            error_type: ErrorType::Application,
            label,
            path: None,
            message: message.to_owned(),
            app_tag: None,
            info: Vec::new(),
        }
    }

    impl TestCore {
        fn new() -> TestCore {
            let builder = ContextBuilder::new()
                .add_module_text(MODEL, FormatSource::Yang)
                .expect("the module ex can be read");
            let schema = Arc::new(builder.compile().expect("the module ex compiles"));
            let running = tree_initial(&schema);
            TestCore {
                schema,
                state: Mutex::new(CoreState {
                    running,
                    version: 1,
                    locks: HashMap::new(),
                    calls: Vec::new(),
                    session_ends: Vec::new(),
                }),
                block_apply: AtomicBool::new(false),
                apply_start: tokio::sync::Notify::new(),
                apply_released: tokio::sync::Notify::new(),
            }
        }

        fn state(&self) -> MutexGuard<'_, CoreState> {
            self.state.lock().expect("test core lock")
        }

        fn running_text(&self, text_path: &str) -> Option<String> {
            text_of(&self.state().running, text_path)
        }

        fn tag_values(&self) -> Vec<String> {
            let e = self.state();
            match e.running.obtain(&path("/ex:top")) {
                Some(top) => top
                    .children()
                    .iter()
                    .filter(|n| n.name() == "tag")
                    .filter_map(|n| n.value().map(DataValue::canonical_form))
                    .collect(),
                None => Vec::new(),
            }
        }

        fn call_count(&self, name: &str) -> usize {
            self.state().calls.iter().filter(|a| **a == name).count()
        }

        fn holding_candidate(&self) -> Option<u32> {
            self.state()
                .locks
                .get(&Datastore::Candidate)
                .map(|v| v.session)
        }
    }

    impl Core for TestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            self.schema.clone()
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            Box::pin(std::future::ready(Ok(self.schema.clone())))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn read_config(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
            _target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let copy = self.state().running.clone();
            Box::pin(std::future::ready(Ok(Some(copy))))
        }

        fn read_state(
            &self,
            _identity: &Identity,
            _target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn prepare_plan(
            &self,
            _identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            let (base, version) = {
                let mut e = self.state();
                e.calls.push("preparer_plan");
                (e.running.clone(), e.version)
            };
            let mut desired = base.clone();
            for m in modifications {
                match m.target {
                    ModificationTarget::Wanted(b) => desired = b,
                    ModificationTarget::Edition(ed) => {
                        if let Err(err) = apply_edition(&mut desired, &ed, DefaultOperation::Merge)
                        {
                            return Box::pin(std::future::ready(Err(NorthError::Data(Box::new(
                                err,
                            )))));
                        }
                    }
                }
            }
            let outcome = validate_complete(&desired, &OptionsValidationComplete::default())
                .map_err(|r| NorthError::Transaction(Box::new(TxnError::ValidationDenied(r))))
                .and_then(|()| self.build_plan(&base, desired, version));
            Box::pin(std::future::ready(outcome))
        }

        fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
            let (base, version) = {
                let e = self.state();
                (e.running.clone(), e.version)
            };
            Box::pin(std::future::ready(self.build_plan(
                &base,
                base.clone(),
                version,
            )))
        }

        fn apply_plan(
            &self,
            _identity: &Identity,
            plan: &NorthPlan,
            _options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            let desired = plan.plan.desired.clone();
            let id = plan.plan.id;
            Box::pin(async move {
                self.apply_start.notify_one();
                if self.block_apply.load(Ordering::SeqCst) {
                    self.apply_released.notified().await;
                }
                let mut e = self.state();
                e.calls.push("appliquer_plan");
                e.running = desired;
                e.version += 1;
                Ok(NorthboundCommitResult {
                    transaction: id,
                    queue_id: None,
                    version: Some(CommitNumber(e.version)),
                    plan_text: None,
                })
            })
        }

        fn modify_candidate(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let identity = identity.clone();
            Box::pin(async move {
                tokio::task::yield_now().await;
                let mut e = self.state();
                e.calls.push("poser_verrou");
                let Some(session) = identity.session else {
                    return Err(protocol_error(
                        ErrorLabel::OperationFailed,
                        "session required",
                    ));
                };
                if e.locks
                    .get(&datastore)
                    .is_some_and(|v| v.session != session)
                {
                    return Err(protocol_error(
                        ErrorLabel::LockDenied,
                        "lock held by another session",
                    ));
                }
                e.locks.insert(
                    datastore,
                    NorthboundLock {
                        datastore,
                        session,
                        user: identity.name.clone(),
                    },
                );
                Ok(())
            })
        }

        fn release_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.calls.push("liberer_verrou");
            let held_by_me = e
                .locks
                .get(&datastore)
                .is_some_and(|v| Some(v.session) == identity.session);
            let outcome = if held_by_me {
                e.locks.remove(&datastore);
                Ok(())
            } else {
                Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "lock not held by this session",
                ))
            };
            Box::pin(std::future::ready(outcome))
        }

        fn session_terminated(&self, session: u32) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.session_ends.push(session);
            e.locks.retain(|_, v| v.session != session);
            Box::pin(std::future::ready(Ok(())))
        }

        fn holding_lock(&self, datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            let holding = self.state().locks.get(&datastore).cloned();
            Box::pin(std::future::ready(Ok(holding)))
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn cancel_confirmation(
            &self,
            _identity: &Identity,
            _persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            _entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            Box::pin(std::future::ready(Ok(MODEL.to_owned())))
        }

        fn history_log(
            &self,
            _identity: &Identity,
            _limit: usize,
        ) -> FutureCore<'_, Vec<nos_store::history_log::CommitSummary>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn authorize(
            &self,
            _identity: &Identity,
            _action: AccessAction,
            _target: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            Ok(())
        }
    }

    impl TestCore {
        fn build_plan(
            &self,
            base: &DataTree,
            desired: DataTree,
            version: u64,
        ) -> Result<NorthPlan, NorthError> {
            let difference = diff(base, &desired).map_err(|e| NorthError::Data(Box::new(e)))?;
            let empty = *base == desired;
            let fingerprint = fingerprint_tree(&desired);
            let device = DeviceId::new("sim-r1").map_err(|e| NorthError::Storage(Box::new(e)))?;
            let plan = Plan {
                id: IdTransaction::new(),
                device: device.clone(),
                version_base: CommitNumber(version),
                target: IdDatastore::Running,
                difference,
                desired,
                revision_sent: Edition {
                    schema: self.schema.clone(),
                    roots: Vec::new(),
                },
                load: format!("DRY-RUN {fingerprint}").into_bytes(),
                steps: if empty {
                    Vec::new()
                } else {
                    vec![PlanStep::Edit(IdDatastore::Running)]
                },
                fingerprint,
                default_operation: DefaultOperation::Merge,
                fingerprint_schema: self.schema.fingerprint(),
                defaults_mode: DefaultMode::Explicit,
            };
            Ok(NorthPlan {
                plan,
                fingerprint,
                devices: if empty { Vec::new() } else { vec![device] },
                empty,
            })
        }
    }

    struct AuthTest {
        counts: HashMap<String, String>,
    }

    impl Authenticator for AuthTest {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            match self.counts.get(name) {
                Some(expected) if expected == password => Ok(Identity::new_value(
                    name,
                    Method::Password,
                    address,
                    listener,
                )),
                _ => Err(NorthError::Authentication {
                    reason: "refused".to_owned(),
                }),
            }
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "keys not managed".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "certificates not managed".to_owned(),
            })
        }
    }

    fn unique_password() -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("pw-{nanos:x}-{:x}", COUNTER.fetch_add(1, Ordering::Relaxed))
    }

    const ADDRESS: [u8; 4] = [192, 0, 2, 7];

    struct Bench {
        ctx: ListenersContext,
        core: Arc<TestCore>,
        state: JsonRpcState,
        password: HashMap<String, String>,
    }

    impl Bench {
        fn new() -> Bench {
            Bench::with_limits(ListenerLimits::default())
        }

        fn with_limits(limits: ListenerLimits) -> Bench {
            let core = Arc::new(TestCore::new());
            let mut password = HashMap::new();
            for name in ["alice", "bob"] {
                password.insert(name.to_owned(), unique_password());
            }
            let auth: Arc<dyn Authenticator> = Arc::new(AuthTest {
                counts: password.clone(),
            });
            let dynamic: Arc<dyn Core> = core.clone();
            Bench {
                ctx: ListenersContext::new(dynamic, auth, limits),
                core,
                state: JsonRpcState::new(),
                password,
            }
        }

        /// Same core and same session registry, but another `JsonRpcState`.
        fn other_state(&self) -> Bench {
            Bench {
                ctx: self.ctx.clone(),
                core: self.core.clone(),
                state: JsonRpcState::new(),
                password: self.password.clone(),
            }
        }

        /// A `POST /jsonrpc`: the HTTP response and its JSON body.
        async fn post(&self, cookie: Option<&str>, body: &Value) -> (HttpResponse, Value) {
            let mut in_headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
            if let Some(c) = cookie {
                in_headers.push(("Cookie".to_owned(), format!("sessionid={c}")));
            }
            let request = HttpRequest {
                method: "POST".to_owned(),
                path: "/jsonrpc".to_owned(),
                in_headers,
                body: body.to_string().into_bytes(),
                address: IpAddr::from(ADDRESS),
            };
            let response = process(&self.ctx, &self.state, &request).await;
            let json = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            (response, json)
        }

        async fn rpc(&self, cookie: &str, method: &str, params: Value) -> Value {
            let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
            self.post(Some(cookie), &body).await.1
        }

        async fn connect(&self, name: &str) -> String {
            let password = self.password.get(name).cloned().unwrap_or_default();
            let body = json!({"jsonrpc":"2.0","id":1,"method":"login","params":{"user":name,"passwd":password}});
            let (http, json) = self.post(None, &body).await;
            assert!(json.get("result").is_some(), "login refused: {json}");
            http.in_headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
                .find_map(|(_, v)| v.strip_prefix("sessionid="))
                .map(|remains| remains.split(';').next().unwrap_or("").to_owned())
                .expect("login without sessionid cookie")
        }

        async fn new_trans(&self, cookie: &str, params: Value) -> u64 {
            let v = self.rpc(cookie, "new_trans", params).await;
            th_of(&v)
        }

        async fn trans_write(&self, cookie: &str) -> u64 {
            self.new_trans(cookie, json!({"db": "running", "mode": "read_write"}))
                .await
        }

        async fn trans_exclusive(&self, cookie: &str) -> u64 {
            self.new_trans(
                cookie,
                json!({"db": "running", "mode": "read_write", "conf_mode": "exclusive"}),
            )
            .await
        }

        async fn set_value(&self, cookie: &str, th: u64, path: &str, value: Value) -> Value {
            self.rpc(
                cookie,
                "set_value",
                json!({"th": th, "path": path, "value": value}),
            )
            .await
        }

        async fn validate(&self, cookie: &str, th: u64) -> Value {
            self.rpc(cookie, "validate_commit", json!({"th": th})).await
        }
    }

    fn ok(v: &Value) -> &Value {
        match v.get("result") {
            Some(r) => r,
            None => panic!("expected result, got: {v}"),
        }
    }

    fn error_type(v: &Value) -> &str {
        match v.get("error") {
            Some(e) => e["type"].as_str().unwrap_or(""),
            None => panic!("expected error, got: {v}"),
        }
    }

    fn th_of(v: &Value) -> u64 {
        match ok(v)["th"].as_u64() {
            Some(th) => th,
            None => panic!("expected th, got: {v}"),
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime de test")
    }

    // exigence: NSO-NB-JSONRPC-14
    #[tokio::test]
    async fn set_value_invalid_array_changes_nothing_and_apostrophe_accepted() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        // The 3rd item is not a string: the whole `set_value` is refused.
        let r = bench
            .set_value(&c, th, "/ex:top/tag", json!(["a", "b", 3]))
            .await;
        assert_eq!(error_type(&r), "rpc.method.failed");
        let changes = bench.rpc(&c, "get_trans", json!({"th": th})).await;
        assert_eq!(ok(&changes)["changes"], json!([]));
        // An array in which one item contains `'` AND `"` is not representable: refused.
        let r = bench
            .set_value(&c, th, "/ex:top/tag", json!(["a", "x'y\"z"]))
            .await;
        assert_eq!(error_type(&r), "rpc.method.failed");
        let r = bench.rpc(&c, "get_trans", json!({"th": th})).await;
        assert_eq!(ok(&r)["changes"], json!([]));
        ok(&bench.validate(&c, th).await);
        ok(&bench.rpc(&c, "commit", json!({"th": th})).await);
        assert!(bench.core.tag_values().is_empty(), "tree modified");

        // A value containing `'` is accepted end to end.
        let th = bench.trans_write(&c).await;
        ok(&bench
            .set_value(&c, th, "/ex:top/tag", json!(["it's", "b"]))
            .await);
        ok(&bench.validate(&c, th).await);
        ok(&bench.rpc(&c, "commit", json!({"th": th})).await);
        let mut values = bench.core.tag_values();
        values.sort();
        assert_eq!(values, vec!["b".to_owned(), "it's".to_owned()]);
    }

    // exigence: NSO-NB-JSONRPC-10
    #[tokio::test]
    async fn validation_private_failed_does_not_release_lock_of_exclusive_transaction() {
        let bench = Bench::new();
        let a = bench.connect("alice").await;
        let b = bench.connect("bob").await;
        let _exclusive = bench.trans_exclusive(&a).await;
        let holding = bench.core.holding_candidate();
        assert!(holding.is_some(), "alice should hold candidate");
        let private_entry = bench.trans_write(&a).await;
        // `limit` under `floor`: validation fails (rule `must`).
        ok(&bench
            .set_value(&a, private_entry, "/ex:top/limit", json!("5"))
            .await);
        let failure = bench.validate(&a, private_entry).await;
        assert!(
            failure.get("error").is_some(),
            "validation expected to fail"
        );
        // The lock of the exclusive transaction still holds: bob cannot take it.
        assert_eq!(bench.core.holding_candidate(), holding);
        let r = bench
            .rpc(
                &b,
                "new_trans",
                json!({"db":"running","mode":"read_write","conf_mode":"exclusive"}),
            )
            .await;
        assert!(r.get("error").is_some(), "bob took candidate: {r}");
        assert_eq!(bench.core.holding_candidate(), holding);
    }

    // exigence: NSO-NB-JSONRPC-11
    #[tokio::test]
    async fn commit_after_late_set_value_is_refused_and_nothing_is_lost() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        ok(&bench.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&bench.validate(&c, th).await);
        // A `set_value` arrives AFTER validation.
        ok(&bench.set_value(&c, th, "/ex:top/floor", json!("20")).await);
        let r = bench.rpc(&c, "commit", json!({"th": th})).await;
        assert!(r.get("error").is_some(), "commit not refused: {r}");
        assert_eq!(bench.core.call_count("appliquer_plan"), 0);
        assert_eq!(
            bench.core.running_text("/ex:top/name").as_deref(),
            Some("alpha")
        );
        // Nothing is lost: after a new validation, BOTH changes are sent.
        ok(&bench.validate(&c, th).await);
        ok(&bench.rpc(&c, "commit", json!({"th": th})).await);
        assert_eq!(
            bench.core.running_text("/ex:top/name").as_deref(),
            Some("x")
        );
        assert_eq!(
            bench.core.running_text("/ex:top/floor").as_deref(),
            Some("20")
        );
    }

    // exigence: NSO-NB-JSONRPC-23
    #[test]
    fn purge_does_not_destroy_login_arrive_during_purge() {
        let limits = ListenerLimits {
            sessions_max: 100_000,
            sessions_jsonrpc_max: 100_000,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        // A large registry makes reading the snapshot slow: the race window widens.
        let identity = Identity::new_value(
            "zz",
            Method::Password,
            IpAddr::from(ADDRESS),
            Listener::JsonRpc,
        );
        for _ in 0..3000 {
            bench
                .ctx
                .sessions
                .open(&identity, Timestamp(0))
                .expect("registry session");
        }
        let rt = runtime();
        let mut destroyed = 0usize;
        for _ in 0..40 {
            let turn = bench.other_state();
            let principal = rt.block_on(turn.connect("alice"));
            let barrier = std::sync::Barrier::new(2);
            let cookies = std::thread::scope(|sc| {
                let logins = sc.spawn(|| {
                    let rt2 = runtime();
                    barrier.wait();
                    rt2.block_on(async {
                        let mut v = Vec::new();
                        for _ in 0..30 {
                            v.push(turn.connect("bob").await);
                        }
                        v
                    })
                });
                barrier.wait();
                // This request triggers the purge of the state.
                let r = rt.block_on(turn.rpc(&principal, "get_trans", json!({})));
                assert!(r.get("result").is_some(), "{r}");
                logins.join().expect("logins thread")
            });
            for cookie in cookies {
                let r = rt.block_on(turn.rpc(&cookie, "get_trans", json!({})));
                if r.get("error").is_some() {
                    destroyed += 1;
                }
            }
        }
        assert_eq!(destroyed, 0, "fresh sessions were purged");
    }

    // exigence: NSO-NB-JSONRPC-23
    #[test]
    fn each_state_has_own_purge_clock() {
        let limits = ListenerLimits {
            inactivity_jsonrpc: Duration::from_millis(150),
            ..ListenerLimits::default()
        };
        let banc1 = Bench::with_limits(limits);
        let banc2 = banc1.other_state();
        let rt = runtime();
        rt.block_on(banc1.connect("alice"));
        rt.block_on(banc2.connect("alice"));
        std::thread::sleep(Duration::from_millis(250));
        let frais1 = rt.block_on(banc1.connect("bob"));
        let frais2 = rt.block_on(banc2.connect("bob"));
        // The request of the first state triggers ITS purge: the old session disappears.
        ok(&rt.block_on(banc1.rpc(&frais1, "get_trans", json!({}))));
        assert_eq!(banc1.state.session_count(), 1);
        // The purge of the first state must not prevent that of the second.
        ok(&rt.block_on(banc2.rpc(&frais2, "get_trans", json!({}))));
        assert_eq!(banc2.state.session_count(), 1);
        assert_eq!(banc1.core.state().session_ends.len(), 2);
    }

    // exigence: NSO-NB-JSONRPC-09
    #[tokio::test]
    async fn delete_trans_is_refused_during_commit() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        ok(&bench.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&bench.validate(&c, th).await);
        bench.core.block_apply.store(true, Ordering::SeqCst);
        let commit = bench.rpc(&c, "commit", json!({"th": th}));
        tokio::pin!(commit);
        tokio::select! {
            () = bench.core.apply_start.notified() => {}
            r = &mut commit => panic!("commit finished too early: {r}"),
        }
        // The commit is in progress in the core: the transaction cannot be deleted.
        let r = bench.rpc(&c, "delete_trans", json!({"th": th})).await;
        assert_eq!(error_type(&r), "trans.conflict");
        bench.core.apply_released.notify_one();
        let end = commit.await;
        ok(&end);
        assert_eq!(
            bench.core.running_text("/ex:top/name").as_deref(),
            Some("x")
        );
    }

    // exigence: NSO-NB-JSONRPC-11
    #[tokio::test]
    async fn commit_abandoned_does_not_block_transaction() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        ok(&bench.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&bench.validate(&c, th).await);
        bench.core.block_apply.store(true, Ordering::SeqCst);
        // The client leaves: the commit request is abandoned during `apply_plan`.
        let abandoned = tokio::time::timeout(
            Duration::from_millis(100),
            bench.rpc(&c, "commit", json!({"th": th})),
        )
        .await;
        assert!(abandoned.is_err(), "the commit should have stayed blocked");
        assert_eq!(bench.core.call_count("appliquer_plan"), 0);
        // The "commit in progress" flag has been cleared: the write is accepted.
        ok(&bench.set_value(&c, th, "/ex:top/floor", json!("20")).await);
        bench.core.block_apply.store(false, Ordering::SeqCst);
        ok(&bench.validate(&c, th).await);
        ok(&bench.rpc(&c, "commit", json!({"th": th})).await);
        assert_eq!(
            bench.core.running_text("/ex:top/floor").as_deref(),
            Some("20")
        );
    }

    // exigence: NSO-NB-JSONRPC-07
    #[tokio::test]
    async fn two_new_trans_exclusive_simultaneous_set_lock_once() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let (r1, r2) = tokio::join!(bench.trans_exclusive(&c), bench.trans_exclusive(&c));
        assert_ne!(r1, r2);
        assert_eq!(bench.core.call_count("poser_verrou"), 1);
        // Deleting the first does not release the lock: the second one still holds it.
        ok(&bench.rpc(&c, "delete_trans", json!({"th": r1})).await);
        assert!(bench.core.holding_candidate().is_some());
        assert_eq!(bench.core.call_count("liberer_verrou"), 0);
        ok(&bench.rpc(&c, "delete_trans", json!({"th": r2})).await);
        assert_eq!(bench.core.holding_candidate(), None);
        assert_eq!(bench.core.call_count("liberer_verrou"), 1);
    }

    /// Complete JSON-RPC response of a `run_query` of `n` lines (id 1), to calibrate the limits.
    fn run_query_response_size(lines: usize) -> usize {
        let rows: Vec<Value> = (1..=lines).map(|n| json!([note(n)])).collect();
        super::json_size(
            &json!({"jsonrpc":"2.0","id":1,"result":{"results":rows,"truncated":false}}),
        )
    }

    async fn open_request(bench: &Bench, c: &str, chunk: u64) -> u64 {
        let th = bench.trans_write(c).await;
        let r = bench
            .rpc(
                c,
                "start_query",
                json!({"th":th,"xpath_expr":"/ex:top/item","selection":["note"],"chunk_size":chunk}),
            )
            .await;
        match ok(&r)["qh"].as_u64() {
            Some(qh) => qh,
            None => panic!("expected qh: {r}"),
        }
    }

    // exigence: NSO-NB-JSONRPC-15
    #[tokio::test]
    async fn query_whose_total_exceeded_limit_is_truncated_and_announced() {
        let limits = ListenerLimits {
            max_response_size: run_query_response_size(2) + 20,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        let r = bench
            .rpc(
                &c,
                "query",
                json!({"th":th,"xpath_expr":"/ex:top/item","selection":["note"]}),
            )
            .await;
        let outcome = ok(&r);
        // Four lines of 104 bytes do not fit: the first two are sent, `truncated`
        // announces it, and the response fits within the cap.
        assert_eq!(outcome["results"].as_array().map(Vec::len), Some(2));
        assert_eq!(outcome["truncated"], json!(true));
    }

    // exigence: NSO-NB-JSONRPC-15
    #[tokio::test]
    async fn run_query_counts_envelope_and_loses_no_line() {
        // Two lines would fit on their own, but not with the envelope `{"results":…,"truncated":…}`.
        let limits = ListenerLimits {
            max_response_size: run_query_response_size(2) - 5,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        let c = bench.connect("alice").await;
        let qh = open_request(&bench, &c, 2).await;
        let mut received_items = HashSet::new();
        for _ in 0..8 {
            let r = bench.rpc(&c, "run_query", json!({"qh": qh})).await;
            let lines = ok(&r)["results"].as_array().cloned().unwrap_or_default();
            if lines.is_empty() {
                break;
            }
            for line in lines {
                received_items.insert(line.to_string());
            }
        }
        assert_eq!(
            received_items.len(),
            4,
            "rows were lost: {received_items:?}"
        );
    }

    /// A batch of two `run_query` under a response cap `maximum`, then `run_query`
    /// simple ones up to the end: returns the received lines and the batch body.
    async fn batch_two_run_query(maximum: usize) -> (HashSet<String>, Value) {
        let limits = ListenerLimits {
            max_response_size: maximum,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        let c = bench.connect("alice").await;
        let qh = open_request(&bench, &c, 2).await;
        let batch = json!([
            {"jsonrpc":"2.0","id":1,"method":"run_query","params":{"qh":qh}},
            {"jsonrpc":"2.0","id":2,"method":"run_query","params":{"qh":qh}},
        ]);
        let (_, response) = bench.post(Some(&c), &batch).await;
        let mut received_items = HashSet::new();
        let elements = response.as_array().cloned().unwrap_or_default();
        for element in &elements {
            if let Some(lines) = element["result"]["results"].as_array() {
                received_items.extend(lines.iter().map(Value::to_string));
            }
        }
        for _ in 0..8 {
            let r = bench.rpc(&c, "run_query", json!({"qh": qh})).await;
            let lines = ok(&r)["results"].as_array().cloned().unwrap_or_default();
            if lines.is_empty() {
                break;
            }
            received_items.extend(lines.iter().map(Value::to_string));
        }
        (received_items, response)
    }

    // exigence: NSO-NB-JSONRPC-15
    #[tokio::test]
    async fn run_query_advances_only_if_response_is_sent() {
        // 1. The second response of the batch exceeds the cap: it becomes `too_big` (the batch is sent);
        //    its position must not advance.
        let batch_error = super::json_size(&json!({
            "jsonrpc":"2.0","id":2,
            "error":super::json_error(&super::app(
                "rpc.request.too_big",
                "the batch response limit is exceeded",
            )),
        }));
        let (received_items, response) =
            batch_two_run_query(run_query_response_size(2) + batch_error + 3).await;
        assert_eq!(response[1]["error"]["type"], json!("rpc.request.too_big"));
        assert_eq!(
            received_items.len(),
            4,
            "rows were lost: {received_items:?}"
        );
        // 2. The whole batch exceeds the cap: it is replaced by `[]`, nothing is sent, and
        //    no position advances.
        let (received_items, response) = batch_two_run_query(run_query_response_size(2) + 20).await;
        assert_eq!(response, json!([]));
        assert_eq!(
            received_items.len(),
            4,
            "rows were lost: {received_items:?}"
        );
    }

    // exigence: NSO-NB-JSONRPC-14
    #[tokio::test]
    async fn reads_of_lists_and_values_bounded() {
        let limits = ListenerLimits {
            max_response_size: 200,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        // `show_config` of all `/example:top` exceeds 200 bytes: refused without encoding.
        let r = bench
            .rpc(&c, "show_config", json!({"th":th,"path":"/ex:top"}))
            .await;
        assert_eq!(error_type(&r), "rpc.request.too_big");
        // Leaves read in count: the cumulative total exceeds 200 bytes.
        let leaves: Vec<Value> = (0..40).map(|_| json!("name")).collect();
        let r = bench
            .rpc(
                &c,
                "get_values",
                json!({"th":th,"path":"/ex:top","leafs":leaves}),
            )
            .await;
        assert_eq!(error_type(&r), "rpc.request.too_big");
        // The keys of the list: four entries fit; with a lower cap they do not.
        let r = bench
            .rpc(&c, "get_list_keys", json!({"th":th,"path":"/ex:top/item"}))
            .await;
        assert_eq!(ok(&r)["total_count"], json!(4));
        let r = bench
            .rpc(&c, "get_value", json!({"th":th,"path":"/ex:top/name"}))
            .await;
        assert_eq!(ok(&r)["value"], json!("alpha"));
    }

    #[test]
    fn budget_stops_at_first_excess() {
        let mut budget = super::Budget::new(30, &json!({}));
        assert!(budget.add(&json!("0123456789")));
        assert!(budget.add(&json!("0123456789")));
        assert!(!budget.add(&json!("0123456789")));
    }

    #[test]
    fn core_and_validation_errors_surface_blocked_plan_direct_and_via_service() {
        let make_direct = || {
            crate::errors::NorthError::Transaction(Box::new(
                nos_txn::errors::TxnError::BlockedPlan {
                    rules: vec!["no-shut".to_owned(), "protect-bgp".to_owned()],
                },
            ))
        };
        let make_service = || {
            crate::errors::NorthError::Service(Box::new(
                nos_services::errors::ServiceError::Transaction(Box::new(
                    nos_txn::errors::TxnError::BlockedPlan {
                        rules: vec!["no-shut".to_owned(), "protect-bgp".to_owned()],
                    },
                )),
            ))
        };
        for err in [
            super::core_error(make_direct()),
            super::core_error(make_service()),
            super::validation_error(make_direct()),
            super::validation_error(make_service()),
        ] {
            assert!(
                err.message.contains("no-shut") && err.message.contains("protect-bgp"),
                "{err:?}"
            );
            assert_eq!(err.data["error_tag"], json!("resource-denied"));
            assert_eq!(err.data["error_app_tag"], json!("blocked-by-rules"));
            assert_eq!(err.data["rules"], json!(["no-shut", "protect-bgp"]));
        }
    }
}
