//! Generated `nos.adapter.v1` gRPC protocol definitions, protocol constants, RPC deadlines, and text sanitization.

use std::time::Duration;

/// Generated protobuf and tonic gRPC client/server stubs for `nos.adapter.v1`.
#[allow(missing_docs, clippy::result_large_err)]
pub mod v1 {
    tonic::include_proto!("nos.adapter.v1");
}

/// Supported `nos.adapter.v1` protocol version (`1`).
pub const PROTOCOL_VERSION: u32 = 1;

/// Protocol identifier string required in `adapter.yaml` and `NOS_ADAPTER_PROTOCOL`.
pub const PROTOCOL_NAME: &str = "nos.adapter.v1";

/// gRPC metadata key carrying the per-launch 256-bit authentication token.
pub const TOKEN_METADATA: &str = "nos-adapter-token";

/// gRPC metadata key carrying W3C trace context.
pub const TRACEPARENT_METADATA: &str = "traceparent";

/// Maximum gRPC message size in bytes (16 MiB).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum UTF-8 byte length of a YANG instance-identifier or filter path.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum number of changes accepted in a single `Prepare` call.
pub const MAX_CHANGES_LIMIT: usize = 100_000;

/// Maximum UTF-8 byte length of an error message from an adapter.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 1024;

/// Maximum UTF-8 byte length of a native plan step or notification text.
pub const MAX_STEP_TEXT_BYTES: usize = 4096;

/// Maximum UTF-8 byte length of a `Prepare` warning entry.
pub const MAX_WARNING_BYTES: usize = 1024;

/// Maximum UTF-8 byte length of `adapter_name` and `adapter_version`.
pub const MAX_ADAPTER_NAME_BYTES: usize = 64;

/// Maximum UTF-8 byte length of `settings_schema_json`.
pub const MAX_SETTINGS_SCHEMA_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length of `FingerprintResponse.value`.
pub const MAX_FINGERPRINT_BYTES: usize = 256;

/// Maximum UTF-8 byte length of `Notification.payload_json`.
pub const MAX_NOTIFICATION_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length of `Capabilities.native_plan_language`.
pub const MAX_NATIVE_LANGUAGE_BYTES: usize = 32;

/// Maximum UTF-8 byte length of an opaque token (`Prepare` token, revert token).
pub const MAX_TOKEN_BYTES: usize = 4096;

/// Maximum number of steps accepted in `PrepareResponse.plan`.
pub const MAX_PLAN_STEPS: usize = 100_000;

/// Maximum number of entries accepted in `PrepareResponse.warnings`.
pub const MAX_WARNINGS: usize = 1_000;

/// Maximum Unix socket path length in bytes (Linux `sun_path` limit minus NUL terminator).
pub const MAX_SOCKET_PATH_BYTES: usize = 107;

/// Per-RPC default deadlines for `nos.adapter.v1`.
///
/// ```
/// use nos_adapter::protocol::RPC_DEADLINES;
///
/// assert_eq!(RPC_DEADLINES.ping.as_secs(), 5);
/// assert_eq!(RPC_DEADLINES.commit.as_secs(), 120);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcDeadlines {
    /// `Describe` deadline (10 s).
    pub describe: Duration,
    /// `Connect` deadline (30 s).
    pub connect: Duration,
    /// `Disconnect` deadline (10 s).
    pub disconnect: Duration,
    /// `GetConfig` deadline (60 s).
    pub get_config: Duration,
    /// `GetState` deadline (60 s).
    pub get_state: Duration,
    /// `Prepare` deadline (60 s).
    pub prepare: Duration,
    /// `Commit` deadline (120 s).
    pub commit: Duration,
    /// `Abort` deadline (30 s).
    pub abort: Duration,
    /// `Revert` deadline (120 s).
    pub revert: Duration,
    /// `Fingerprint` deadline (15 s).
    pub fingerprint: Duration,
    /// `Action` deadline (240 s).
    pub action: Duration,
    /// `Notifications` stream open deadline (10 s).
    pub notifications_open: Duration,
    /// `Ping` health check deadline (5 s).
    pub ping: Duration,
}

impl Default for RpcDeadlines {
    fn default() -> Self {
        RPC_DEADLINES
    }
}

/// Default per-RPC deadlines (`Describe` 10 s, `Connect` 30 s, `GetConfig` 60 s, `Commit` 120 s, `Ping` 5 s, etc.).
pub const RPC_DEADLINES: RpcDeadlines = RpcDeadlines {
    describe: Duration::from_secs(10),
    connect: Duration::from_secs(30),
    disconnect: Duration::from_secs(10),
    get_config: Duration::from_secs(60),
    get_state: Duration::from_secs(60),
    prepare: Duration::from_secs(60),
    commit: Duration::from_secs(120),
    abort: Duration::from_secs(30),
    revert: Duration::from_secs(120),
    fingerprint: Duration::from_secs(15),
    action: Duration::from_secs(240),
    notifications_open: Duration::from_secs(10),
    ping: Duration::from_secs(5),
};

/// Returns `true` for Unicode format characters (general category `Cf`): zero-width characters,
/// bidirectional overrides, byte-order marks, tag characters, etc.
fn is_format_char(ch: char) -> bool {
    matches!(u32::from(ch),
        0x00AD
        | 0x0600..=0x0605
        | 0x061C
        | 0x06DD
        | 0x070F
        | 0x0890..=0x0891
        | 0x08E2
        | 0x180E
        | 0x200B..=0x200F
        | 0x202A..=0x202E
        | 0x2060..=0x2064
        | 0x2066..=0x206F
        | 0xFEFF
        | 0xFFF9..=0xFFFB
        | 0x110BD
        | 0x110CD
        | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A
        | 0xE0001
        | 0xE0020..=0xE007F)
}

/// Sanitizes untrusted text received from an adapter before logging, displaying, or storing it.
///
/// Replaces Unicode control/format characters (`Cc` and `Cf`) with `' '` (optionally preserving
/// `\n` and `\t` when `preserve_newlines` is true), then truncates to `max_bytes` UTF-8 bytes on a
/// character boundary, appending `"…"` if truncated.
///
/// ```
/// use nos_adapter::protocol::sanitize_text;
///
/// assert_eq!(sanitize_text("ok", 64, false), "ok");
/// ```
pub fn sanitize_text(input: &str, max_bytes: usize, preserve_newlines: bool) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut truncated = false;
    for ch in input.chars() {
        let mapped = if preserve_newlines && (ch == '\n' || ch == '\t') {
            ch
        } else if ch.is_control() || is_format_char(ch) {
            ' '
        } else {
            ch
        };
        let char_len = mapped.len_utf8();
        if out.len().saturating_add(char_len) > max_bytes {
            truncated = true;
            break;
        }
        out.push(mapped);
    }
    if truncated {
        let ellipsis = "…";
        while out.len().saturating_add(ellipsis.len()) > max_bytes {
            if out.pop().is_none() {
                return String::new();
            }
        }
        out.push_str(ellipsis);
    }
    out
}
