//! OAuth 2.1 resource-server side of the MCP endpoint (MCP `2026-07-28` "Authorization").
//!
//! - Only `Authorization: Bearer` is accepted (never a token in the URI).
//! - The token's `aud` must be the canonical resource URI ([`McpPolicy::resource`], RFC 8707):
//!   a token issued for RESTCONF or another server is refused, and no token is passed through.
//! - `401` carries `WWW-Authenticate: Bearer resource_metadata=…, scope=…` (RFC 9728 §5.1),
//!   with `error="invalid_token"` when a token was presented (RFC 6750 §3.1).
//! - `403 insufficient_scope` names the scope to request (step-up authorization).

use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use super::protocol::{self, McpError};
use super::{McpPolicy, McpScopes};
use crate::tls::{Identity, Listener, ListenersContext};

/// Authenticates the request's Bearer token for the MCP resource.
///
/// # Errors
///
/// Whether a token was presented (to build the `401` challenge with [`challenge`]).
pub async fn authenticate(
    context: &ListenersContext,
    policy: &McpPolicy,
    headers: &HeaderMap,
    address: IpAddr,
) -> Result<Identity, bool> {
    let header = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());
    let Some(header) = header else {
        return Err(false);
    };
    let Some(token) = crate::restconf::decoder_bearer(header) else {
        return Err(true);
    };
    let token = zeroize::Zeroizing::new(token.to_owned());
    let authenticator = Arc::clone(&context.authenticator);
    let audience = policy.resource.clone();
    let verified = tokio::task::spawn_blocking(move || {
        authenticator.verify_bearer_for_audience(token.as_str(), &audience, address, Listener::Mcp)
    })
    .await;
    match verified {
        Ok(Ok(identity)) => Ok(identity),
        Ok(Err(error)) => {
            tracing::info!(target: "nos::mcp", %address, reason = %error, "MCP bearer token refused");
            Err(true)
        }
        Err(_) => Err(true),
    }
}

fn quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `401 Unauthorized` with the RFC 9728 challenge. `token_presented` adds
/// `error="invalid_token"`.
pub fn challenge(policy: &McpPolicy, token_presented: bool) -> Response {
    let mut value = format!(
        "Bearer resource_metadata=\"{}\", scope=\"{}\"",
        quoted(&policy.resource_metadata_url()),
        quoted(&policy.scopes.read)
    );
    if token_presented {
        value.push_str(", error=\"invalid_token\"");
    }
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", value)
        .header("cache-control", "no-store")
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response())
}

/// `403 Forbidden` with `error="insufficient_scope"` and the scope to request. With a request
/// id, the body is a JSON-RPC error so that the client can relate it to its call.
pub fn insufficient_scope(policy: &McpPolicy, scope: &str, id: Option<&Value>) -> Response {
    let error = McpError {
        code: protocol::INSUFFICIENT_SCOPE,
        message: format!("The access token lacks the {scope} scope"),
        data: None,
    };
    let mut response = protocol::error_response(StatusCode::FORBIDDEN, id, &error);
    let value = format!(
        "Bearer error=\"insufficient_scope\", scope=\"{}\", resource_metadata=\"{}\", \
         error_description=\"additional scope required\"",
        quoted(scope),
        quoted(&policy.resource_metadata_url())
    );
    if let Ok(value) = axum::http::HeaderValue::from_str(&value) {
        response.headers_mut().insert("www-authenticate", value);
    }
    response
}

/// Whether the token grants the read tools (`read` or `propose` scope).
pub fn grants_read(identity: &Identity, scopes: &McpScopes) -> bool {
    identity
        .scopes()
        .iter()
        .any(|s| *s == scopes.read || *s == scopes.propose)
}

/// Whether the token grants the plan preview tools (`propose` scope).
pub fn grants_propose(identity: &Identity, scopes: &McpScopes) -> bool {
    identity.scopes().contains(&scopes.propose)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::McpMode;
    use crate::tls::Method;

    fn policy() -> McpPolicy {
        McpPolicy::new(McpMode::Propose, "https://nos.example.net/mcp")
    }

    fn header(response: &Response) -> String {
        response
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    // RFC 9728 section 5.1: resource_metadata in the WWW-Authenticate challenge
    // exigence: BRIEF-TEST-1
    #[test]
    fn challenge_points_to_metadata_and_flags_invalid_tokens() {
        let anonymous = challenge(&policy(), false);
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            header(&anonymous),
            "Bearer resource_metadata=\"https://nos.example.net/.well-known/oauth-protected-resource/mcp\", scope=\"nos:read\""
        );
        assert!(header(&challenge(&policy(), true)).ends_with("error=\"invalid_token\""));
    }

    // MCP 2026-07-28: insufficient_scope names the scope
    // exigence: BRIEF-TEST-1
    #[test]
    fn insufficient_scope_names_the_missing_scope() {
        let response = insufficient_scope(&policy(), "nos:propose", Some(&Value::from(3)));
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let value = header(&response);
        assert!(value.starts_with("Bearer error=\"insufficient_scope\", scope=\"nos:propose\""));
    }

    // MCP 2026-07-28: propose implies read
    // exigence: BRIEF-TEST-1
    #[test]
    fn scope_hierarchy() {
        let scopes = McpScopes::default();
        let base = Identity::new_value(
            "alice",
            Method::Bearer,
            IpAddr::from([192, 0, 2, 1]),
            Listener::Mcp,
        );
        let none = base.clone();
        let read = base.clone().with_scopes(vec!["nos:read".to_owned()]);
        let propose = base.with_scopes(vec!["openid".to_owned(), "nos:propose".to_owned()]);
        assert!(!grants_read(&none, &scopes));
        assert!(grants_read(&read, &scopes) && !grants_propose(&read, &scopes));
        assert!(grants_read(&propose, &scopes) && grants_propose(&propose, &scopes));
    }
}
