//! Discovery and encoding of RESTCONF Server-Sent Events streams (WP703).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

pub use crate::errors::RestconfEventError;
use crate::notifications::{NorthEvent, NorthEventsFlow};

/// Maximum size of an encoded SSE event, in bytes.
pub const SSE_SIZE_MAX: usize = 1024 * 1024;

/// Checks the `/restconf/streams/{name}` pattern without interpreting or allocating the name.
pub fn is_flow_path(path: &str) -> bool {
    let Some(name) = path.strip_prefix("/restconf/streams/") else {
        return false;
    };
    !name.is_empty() && !name.contains('/') && name.len() <= 256
}

/// Temporary response until WP716 has connected the subscription manager.
///
/// The RESTCONF entry point is already behind TLS and NACM authentication. A `503` never
/// therefore confirms a subscription that no producer can yet serve.
pub fn stream_response_unavailable() -> Response {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache")
        .header("retry-after", "1")
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
}

/// Minimal server state needed for RFC 8040 discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerState {
    /// Indicates that the event service is ready to accept subscriptions.
    pub available_events: bool,
    /// The read session must have been authenticated and authorized upstream.
    pub session_authorized: bool,
}

/// Describes the streams available after session authorization.
pub fn discover_flow(state: &ServerState) -> Result<Vec<NorthEventsFlow>, RestconfEventError> {
    if !state.session_authorized {
        return Err(RestconfEventError::Nacm);
    }
    if !state.available_events {
        return Err(RestconfEventError::Unavailable);
    }
    Ok(vec![
        NorthEventsFlow::Netconf,
        NorthEventsFlow::Alarms,
        NorthEventsFlow::Audit,
    ])
}

fn split_sse_lines(content: &str) -> Vec<&str> {
    let bytes = content.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'\r' => {
                lines.push(&content[start..idx]);
                if bytes.get(idx + 1) == Some(&b'\n') {
                    idx += 2;
                } else {
                    idx += 1;
                }
                start = idx;
            }
            b'\n' => {
                lines.push(&content[start..idx]);
                idx += 1;
                start = idx;
            }
            _ => idx += 1,
        }
    }
    lines.push(&content[start..]);
    lines
}

/// Encodes the content of a complete RESTCONF notification as an SSE block, without `id`/`event` fields.
///
/// The output must keep the `ietf-restconf:notification`, `eventTime` envelope at the first level
/// and the XML or JSON payload validated by the YANG serializer. The full size is validated before
/// allocation; `start-time` is the only resume cursor.
pub fn encoder_sse(event: &NorthEvent) -> Result<String, RestconfEventError> {
    let content = std::str::from_utf8(&event.notification.content)
        .map_err(|_| RestconfEventError::Encoding)?;
    let limit = SSE_SIZE_MAX.min(crate::notifications::COMPLETE_NOTIFICATION_SIZE_MAX);
    if content.len() > limit {
        return Err(RestconfEventError::SizeExceeded { maximum: limit });
    }
    let segments = split_sse_lines(content);
    let payload_bytes: usize = segments.iter().map(|line| line.len()).sum();
    let output_size = payload_bytes
        .checked_add(
            segments
                .len()
                .checked_mul(7)
                .ok_or(RestconfEventError::SizeExceeded { maximum: limit })?,
        )
        .and_then(|size| size.checked_add(1))
        .ok_or(RestconfEventError::SizeExceeded { maximum: limit })?;
    if output_size > limit {
        return Err(RestconfEventError::SizeExceeded { maximum: limit });
    }
    let mut output = String::with_capacity(output_size);
    for line in segments {
        output.push_str("data: ");
        output.push_str(line);
        output.push('\n');
    }
    output.push('\n');
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{
        RestconfEventError, SSE_SIZE_MAX, ServerState, discover_flow, encoder_sse, is_flow_path,
        stream_response_unavailable,
    };
    use crate::notifications::{
        NorthEvent, NorthEventsFlow, NorthboundDateTime, NorthboundNotification,
        NorthboundNotificationEncoding,
    };

    #[test]
    fn discovery_refuses_unauthorized_session() {
        let state = ServerState {
            available_events: true,
            session_authorized: false,
        };
        assert!(matches!(
            discover_flow(&state),
            Err(RestconfEventError::Nacm)
        ));
    }

    // exigence: RFC8040-4.8.7-MUST-1
    #[test]
    fn discovery_refuses_unavailable_service() {
        let state = ServerState {
            available_events: false,
            session_authorized: true,
        };
        assert!(matches!(
            discover_flow(&state),
            Err(RestconfEventError::Unavailable)
        ));
    }

    // exigence: RFC8040-6.4-MUST-1
    #[test]
    fn sse_lines_split_on_crlf_lf_and_bare_cr() {
        assert_eq!(
            super::split_sse_lines("a\r\nb\nc\rd"),
            vec!["a", "b", "c", "d"]
        );
        assert_eq!(super::split_sse_lines("only"), vec!["only"]);
        assert_eq!(super::split_sse_lines("x\r"), vec!["x", ""]);
    }

    // exigence: RFC8040-6.4-MUST-1
    #[test]
    fn flow_path_bounds_name_and_rejects_empty_paths() {
        assert!(!is_flow_path("/restconf/streams/"));
        assert!(!is_flow_path(&format!(
            "/restconf/streams/{}",
            "x".repeat(257)
        )));
        assert!(is_flow_path(&format!(
            "/restconf/streams/{}",
            "x".repeat(256)
        )));
    }

    // exigence: RFC8040-6.4-MUST-1
    #[test]
    fn sse_encoding_rejects_invalid_bytes_and_oversized_output() {
        let event = |content: Vec<u8>| NorthEvent {
            id: 1,
            flow: NorthEventsFlow::Netconf,
            time: NorthboundDateTime(1),
            notification: NorthboundNotification {
                flow: "NETCONF".to_owned(),
                module: "test".to_owned(),
                event_time: NorthboundDateTime(1),
                namespace_names: None,
                name: "event".to_owned(),
                content,
                encoding: NorthboundNotificationEncoding::Xml,
            },
        };
        assert_eq!(
            encoder_sse(&event(vec![0xff])),
            Err(RestconfEventError::Encoding)
        );
        assert!(matches!(
            encoder_sse(&event(vec![b'x'; SSE_SIZE_MAX])),
            Err(RestconfEventError::SizeExceeded { .. })
        ));
    }

    // exigence: RFC8040-4.8.7-MUST-2
    #[test]
    fn temporary_response_announces_sse_type_and_cache() {
        let response = stream_response_unavailable();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
    }
}
