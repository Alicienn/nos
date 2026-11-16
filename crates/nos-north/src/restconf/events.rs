//! Découverte et encodage des flux RESTCONF Server-Sent Events (WP703).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

pub use crate::errors::RestconfEventError;
use crate::notifications::{NorthEvent, NorthEventsFlow};

/// Taille maximale d'un événement SSE encodé, en octets.
pub const SSE_SIZE_MAX: usize = 1024 * 1024;

/// Vérifie le patron `/restconf/streams/{name}` sans interpréter ou allouer le nom.
pub fn is_flow_path(path: &str) -> bool {
    let Some(name) = path.strip_prefix("/restconf/streams/") else {
        return false;
    };
    !name.is_empty() && !name.contains('/') && name.len() <= 256
}

/// Réponse temporaire tant que WP716 n'a pas raccordé le gestionnaire de souscriptions.
///
/// Le point d'entrée RESTCONF est déjà derrière l'authentification TLS et NACM. Un `503` ne
/// confirme donc jamais un abonnement qu'aucun producteur ne peut encore servir.
pub fn stream_response_unavailable() -> Response {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache")
        .header("retry-after", "1")
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
}

/// État minimal du serveur nécessaire à la découverte RFC 8040.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerState {
    /// Indique que le service d'événements est prêt à accepter des abonnements.
    pub available_events: bool,
    /// La session de consultation doit avoir été authentifiée et autorisée en amont.
    pub session_authorized: bool,
}

/// Décrit les flux disponibles après autorisation de la session.
pub fn discover_flow(
    state: &ServerState,
) -> Result<Vec<NorthEventsFlow>, RestconfEventError> {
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

/// Encode le contenu d'une notification RESTCONF complète comme bloc SSE, sans champs `id`/`event`.
///
/// La sortie doit conserver l'enveloppe `ietf-restconf:notification`, `eventTime` au premier niveau
/// et le payload XML ou JSON validé par le sérialiseur YANG. La taille complète est validée avant
/// allocation; `start-time` est le seul curseur de reprise.
pub fn encoder_sse(event: &NorthEvent) -> Result<String, RestconfEventError> {
    let content = std::str::from_utf8(&event.notification.content)
        .map_err(|_| RestconfEventError::Encoding)?;
    let limit = SSE_SIZE_MAX.min(crate::notifications::COMPLETE_NOTIFICATION_SIZE_MAX);
    if content.len() > limit {
        return Err(RestconfEventError::SizeExceeded { maximum: limit });
    }
    let lines = content.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let output_size = content
        .len()
        .checked_add(
            lines
                .checked_mul(7)
                .ok_or(RestconfEventError::SizeExceeded { maximum: limit })?,
        )
        .and_then(|size| size.checked_add(1))
        .ok_or(RestconfEventError::SizeExceeded { maximum: limit })?;
    if output_size > limit {
        return Err(RestconfEventError::SizeExceeded { maximum: limit });
    }
    let mut output = String::with_capacity(output_size);
    for line in content.split('\n') {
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
        RestconfEventError, ServerState, SSE_SIZE_MAX, discover_flow, encoder_sse,
        is_flow_path, stream_response_unavailable,
    };
    use crate::notifications::{
        NorthboundDateTime, NorthboundNotificationEncoding, NorthEvent, NorthEventsFlow,
        NorthboundNotification,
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
