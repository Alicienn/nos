//! RESTCONF server (RFC 8040).

pub mod data;
pub mod discovery;
pub mod events;
pub mod operations;
pub mod request;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::errors::{NorthError, SituationHttp};
use crate::netconf_server::session::ConfigSsh;
use crate::tls::{self, ConfigTls, Identity, Listener, ListenersContext};
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Extension, Router};

/// Builds the RESTCONF router, which shares the discovery, data and operations handlers.
///
/// The JSON-RPC endpoint (`/jsonrpc`) is mounted on the same router, with its own session state:
/// it authenticates by `login` and a session cookie, not by the HTTP `Authorization` header.
/// The MCP endpoint (`/mcp`) and its OAuth protected resource metadata are mounted too; they
/// answer `404` while MCP is disabled (see [`crate::mcp`]).
pub fn router(context: Arc<ListenersContext>) -> Router {
    let jsonrpc_state = Arc::new(crate::jsonrpc::JsonRpcState::new());
    Router::new()
        .route("/jsonrpc", any(process_jsonrpc))
        .route("/jsonrpc/{*rest}", any(process_jsonrpc))
        .route(crate::mcp::MCP_PATH, any(crate::mcp::handle_mcp))
        .route(
            crate::mcp::RESOURCE_METADATA_ROOT,
            any(crate::mcp::handle_resource_metadata),
        )
        .route(
            crate::mcp::RESOURCE_METADATA_PATH,
            any(crate::mcp::handle_resource_metadata),
        )
        .fallback(any(process_http))
        .layer(Extension(jsonrpc_state))
        .layer(Extension(context.clone()))
        .layer(middleware::from_fn_with_state(
            context,
            apply_request_timeout,
        ))
}

async fn apply_request_timeout(
    State(context): State<Arc<ListenersContext>>,
    request: Request,
    next: Next,
) -> Response {
    match tokio::time::timeout(context.limits.request_max_duration, next.run(request)).await {
        Ok(response) => response,
        Err(_) => http_error(
            NorthError::Limit {
                limit: "duree-requete".to_owned(),
                maximum: context
                    .limits
                    .request_max_duration
                    .as_millis()
                    .min(u64::MAX as u128) as u64,
            },
            408,
        ),
    }
}

/// Serves one HTTP request of `/jsonrpc`: reads the bounded body, runs [`crate::jsonrpc::process`]
/// and turns its response into an HTTP response.
async fn process_jsonrpc(
    Extension(context): Extension<Arc<ListenersContext>>,
    Extension(state): Extension<Arc<crate::jsonrpc::JsonRpcState>>,
    client_address: Option<Extension<SocketAddr>>,
    request: Request,
) -> Response {
    if request.uri().to_string().len() > context.limits.max_uri_length {
        return http_error(
            NorthError::Limit {
                limit: "longueur-uri".to_owned(),
                maximum: context.limits.max_uri_length as u64,
            },
            414,
        );
    }
    let headers_size = request
        .headers()
        .iter()
        .fold(0usize, |checksum, (name, value)| {
            checksum
                .saturating_add(name.as_str().len())
                .saturating_add(value.as_bytes().len())
        });
    if headers_size > context.limits.max_headers_size {
        return http_error(
            NorthError::Limit {
                limit: "taille-entetes".to_owned(),
                maximum: context.limits.max_headers_size as u64,
            },
            431,
        );
    }
    let (parts, body) = request.into_parts();
    let maximum = context.limits.message_max_size;
    let body = match tokio::time::timeout(
        context.limits.body_read_timeout,
        to_bytes(body, maximum.saturating_add(1)),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return http_error(
                NorthError::Limit {
                    limit: "taille-message".into(),
                    maximum: maximum as u64,
                },
                413,
            );
        }
        Err(_) => {
            return http_error(
                NorthError::Limit {
                    limit: "delai-corps".into(),
                    maximum: maximum as u64,
                },
                408,
            );
        }
    };
    let in_headers = parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_owned(), v.to_owned()))
        })
        .collect();
    let http_request = crate::jsonrpc::HttpRequest {
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        in_headers,
        body: body.to_vec(),
        address: client_address.map_or(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            |Extension(v)| v.ip(),
        ),
    };
    let answer = crate::jsonrpc::process(&context, &state, &http_request).await;
    let mut response = Response::new(Body::from(answer.body));
    *response.status_mut() = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    for (name, value) in answer.in_headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            response.headers_mut().append(name, value);
        }
    }
    response
}

struct PrefixedFlow<T> {
    flow: T,
    path_prefix: Vec<u8>,
    position: usize,
}

impl<T> PrefixedFlow<T> {
    fn new(flow: T, path_prefix: Vec<u8>) -> Self {
        Self {
            flow,
            path_prefix,
            position: 0,
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedFlow<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.position < self.path_prefix.len() {
            let end = self
                .path_prefix
                .len()
                .min(self.position.saturating_add(buf.remaining()));
            buf.put_slice(&self.path_prefix[self.position..end]);
            self.position = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.flow).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedFlow<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.flow).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.flow).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.flow).poll_shutdown(cx)
    }
}

async fn process_http(
    Extension(context): Extension<Arc<ListenersContext>>,
    identity_certificate: Option<Extension<Identity>>,
    client_address: Option<Extension<SocketAddr>>,
    request: Request,
) -> Response {
    let uri_path = request.uri().path().to_owned();
    let host_meta = uri_path == "/.well-known/host-meta";
    if request.uri().to_string().len() > context.limits.max_uri_length {
        return http_error(
            NorthError::Limit {
                limit: "longueur-uri".to_owned(),
                maximum: context.limits.max_uri_length as u64,
            },
            414,
        );
    }
    let headers_size = request
        .headers()
        .iter()
        .fold(0usize, |checksum, (name, value)| {
            checksum
                .saturating_add(name.as_str().len())
                .saturating_add(value.as_bytes().len())
        });
    if headers_size > context.limits.max_headers_size {
        return http_error(
            NorthError::Limit {
                limit: "taille-entetes".to_owned(),
                maximum: context.limits.max_headers_size as u64,
            },
            431,
        );
    }

    // The public resource depends neither on identity nor on the body. Replying here prevents an
    // anonymous client from holding an HTTPS permit while a slow or large body is read.
    if host_meta {
        if matches!(
            request.method(),
            &axum::http::Method::GET | &axum::http::Method::HEAD
        ) {
            return public_discovery_response(
                request.uri(),
                request.method() == axum::http::Method::HEAD,
            );
        }
        let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        response
            .headers_mut()
            .insert("allow", HeaderValue::from_static("GET, HEAD, OPTIONS"));
        return response;
    }

    let supports_bearer = context.authenticator.supports_bearer();
    let identity = if host_meta {
        None
    } else if let Some(Extension(identity)) = identity_certificate {
        Some(identity)
    } else {
        let Some(auth_header) = request
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return not_authenticated(supports_bearer);
        };
        let auth = context.authenticator.clone();
        let client = client_address.map_or(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            |Extension(v)| v.ip(),
        );
        if let Some((name, password)) = decoder_basic(auth_header) {
            match tokio::task::spawn_blocking(move || {
                auth.verify_password(&name, &password, client, Listener::Restconf)
            })
            .await
            {
                Ok(Ok(id)) => Some(id),
                _ => return not_authenticated(supports_bearer),
            }
        } else if let Some(token) = decoder_bearer(auth_header) {
            let token_owned = zeroize::Zeroizing::new(token.to_owned());
            match tokio::task::spawn_blocking(move || {
                auth.verify_bearer(token_owned.as_str(), client, Listener::Restconf)
            })
            .await
            {
                Ok(Ok(id)) => Some(id),
                _ => return not_authenticated(supports_bearer),
            }
        } else {
            return not_authenticated(supports_bearer);
        }
    };

    let (parts, body) = request.into_parts();
    let maximum = context.limits.message_max_size;
    let body = match tokio::time::timeout(context.limits.body_read_timeout, to_bytes(body, maximum))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return http_error(
                NorthError::Limit {
                    limit: "taille-message".into(),
                    maximum: maximum as u64,
                },
                413,
            );
        }
        Err(_) => {
            return http_error(
                NorthError::Limit {
                    limit: "delai-corps".into(),
                    maximum: maximum as u64,
                },
                408,
            );
        }
    };
    let Some(identity) = identity else {
        return public_discovery_response(&parts.uri, false);
    };
    let Some(method) = request::HttpMethod::from_text(parts.method.as_str()) else {
        let mut response = http_error(
            NorthError::Usage {
                message: "HTTP method not supported".into(),
            },
            405,
        );
        let authorized = if uri_path == "/restconf/operations"
            || uri_path.starts_with("/restconf/operations/")
        {
            "POST, OPTIONS"
        } else if uri_path == "/restconf/data" || uri_path.starts_with("/restconf/data/") {
            "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
        } else {
            "GET, HEAD, OPTIONS"
        };
        if let Ok(value) = HeaderValue::from_str(authorized) {
            response.headers_mut().insert("allow", value);
        }
        return response;
    };
    let in_headers = parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_owned(), v.to_owned()))
        })
        .collect();
    let path = parts.uri.path();
    if events::is_flow_path(path) {
        if method == request::HttpMethod::Get
            && parts
                .headers
                .get(axum::http::header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(',')
                        .any(|part| part.trim().starts_with("text/event-stream"))
                })
        {
            return events::stream_response_unavailable();
        }
        let mut response = StatusCode::NOT_ACCEPTABLE.into_response();
        response.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/yang-data+json"),
        );
        return response;
    }
    let uri = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_owned(), ToString::to_string);
    let req = data::RestconfRequest {
        method,
        uri,
        in_headers,
        body: body.to_vec(),
        identity,
    };
    let is_data_document = path == "/restconf/data" || path.starts_with("/restconf/data/");
    let response = if is_discovery_path(path) {
        discovery::process(&context, &req).await
    } else if is_data_document {
        data::process(&context, &req).await
    } else if path == "/restconf/operations" || path.starts_with("/restconf/operations/") {
        operations::process(&context, &req).await
    } else {
        let mut r = data::error_response(
            &NorthError::Usage {
                message: "unknown RESTCONF path".into(),
            },
            SituationHttp::General,
            data::BodyFormat::Json,
        );
        r.status = 404;
        r
    };
    to_http(response)
}

fn is_discovery_path(path: &str) -> bool {
    matches!(
        path,
        "/restconf"
            | "/restconf/"
            | "/restconf/yang-library-version"
            | "/restconf/data/ietf-yang-library:yang-library"
            | "/restconf/data/ietf-yang-library:modules-state"
            | "/restconf/data/ietf-restconf-monitoring:restconf-state"
            | "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities"
            | "/restconf/data/ietf-restconf-monitoring:restconf-state/streams"
    ) || path.starts_with("/restconf/yang/")
}

fn public_discovery_response(uri: &axum::http::Uri, head: bool) -> Response {
    if uri.path() == "/.well-known/host-meta" {
        let body = discovery::host_meta();
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/xrd+xml")
            .body(if head {
                Body::empty()
            } else {
                Body::from(body)
            })
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    StatusCode::UNAUTHORIZED.into_response()
}

fn to_http(response: data::RestconfResponse) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    for (name, value) in response.in_headers {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            builder = builder.header(n, v);
        }
    }
    builder
        .body(Body::from(response.body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn http_error(error: NorthError, status: u16) -> Response {
    let mut r = data::error_response(&error, SituationHttp::General, data::BodyFormat::Json);
    r.status = status;
    to_http(r)
}

/// Canonical response for an absent target or a target hidden by NACM.
///
/// Both cases go through this same construction so as to have the same status, body and visible
/// headers (RFC 8341 §5). The caller supplies neither path nor identifier to this function.
pub fn response_invisible_target() -> Response {
    let error = NorthError::Protocol {
        error_type: crate::errors::ErrorType::Application,
        label: crate::errors::ErrorLabel::InvalidValue,
        path: None,
        message: "target unavailable".to_owned(),
        app_tag: None,
        info: Vec::new(),
    };
    let mut response = data::error_response(&error, SituationHttp::General, data::BodyFormat::Json);
    response.status = 404;
    to_http(response)
}

fn not_authenticated(supports_bearer: bool) -> Response {
    let challenge = if supports_bearer {
        "Bearer realm=\"RESTCONF\", Basic realm=\"RESTCONF\""
    } else {
        "Basic realm=\"RESTCONF\""
    };
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", challenge)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response())
}

pub(crate) fn decoder_bearer(header: &str) -> Option<&str> {
    let (schema, rest) = header.split_once(' ')?;
    if !schema.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty()
        || token.len() > crate::aaa::oidc::MAX_JWT_BYTES
        || !token.is_ascii()
        || token.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return None;
    }
    Some(token)
}

fn decoder_basic(header: &str) -> Option<(String, String)> {
    let (schema, encoded) = header.split_once(' ')?;
    if !schema.eq_ignore_ascii_case("Basic") {
        return None;
    }
    if encoded.len() > 1500 || !encoded.is_ascii() {
        return None;
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 4 * 3);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in encoded.bytes() {
        if byte == b'=' {
            break;
        }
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
            bytes.push((accumulator >> bits) as u8);
        }
    }
    let decoded = std::str::from_utf8(&bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    if user.is_empty() || pass.is_empty() {
        return None;
    }
    Some((user.to_owned(), pass.to_owned()))
}

/// Running HTTPS RESTCONF server.
#[derive(Debug)]
pub struct HttpsServer {
    address: SocketAddr,
    stopping: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}
impl HttpsServer {
    /// Address actually listened on.
    pub fn local_address(&self) -> SocketAddr {
        self.address
    }
    /// Stops listening and ends the ongoing connections.
    pub async fn stop(self) {
        let _ = self.stopping.send(());
        let _ = tokio::time::timeout(Duration::from_secs(10), self.task).await;
    }
}

struct AddressPermit {
    counts: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
    ip: std::net::IpAddr,
}

impl AddressPermit {
    fn try_acquire(
        counts: &Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
        ip: std::net::IpAddr,
        maximum: usize,
    ) -> Option<Self> {
        if maximum == 0 {
            return None;
        }
        let mut guard = counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = guard.entry(ip).or_insert(0);
        if *current >= maximum {
            return None;
        }
        *current = current.saturating_add(1);
        drop(guard);
        Some(Self {
            counts: Arc::clone(counts),
            ip,
        })
    }
}

impl Drop for AddressPermit {
    fn drop(&mut self) {
        let mut guard = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(current) = guard.get_mut(&self.ip) {
            *current = current.saturating_sub(1);
            if *current == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

/// Starts the HTTPS server with mandatory TLS.
pub async fn start_https(
    address: SocketAddr,
    tls_config: &ConfigTls,
    context: Arc<ListenersContext>,
) -> Result<HttpsServer, NorthError> {
    let tls = tls::config_server(tls_config).map_err(|e| NorthError::Tls {
        reason: format!("restconf : {e}"),
    })?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|e| NorthError::Tls {
            reason: format!("restconf: cannot listen on {address}: {e}"),
        })?;
    let address = listener.local_addr().map_err(|e| NorthError::Tls {
        reason: format!("restconf: listen address unavailable: {e}"),
    })?;
    let app = router(context.clone());
    let max_connections = Arc::new(tokio::sync::Semaphore::new(
        context.limits.max_https_connections,
    ));
    let per_address = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let limits = context.limits.clone();
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let (socket, peer) = match accepted {
                        Ok(connection) => connection,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = max_connections.clone().try_acquire_owned() else { continue };
                    let Some(addr_permit) = AddressPermit::try_acquire(
                        &per_address,
                        peer.ip(),
                        limits.max_connections_per_address,
                    ) else {
                        continue;
                    };
                    // Without TCP_NODELAY, Nagle and delayed ACK add ~40 ms per exchange (WP530).
                    if socket.set_nodelay(true).is_err() {
                        continue;
                    }
                    let acceptor = acceptor.clone();
                    let app = app.clone();
                    let context = context.clone();
                    let limits = limits.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        let _addr_permit = addr_permit;
                        if let Ok(Ok(stream)) = tokio::time::timeout(limits.handshake_timeout, acceptor.accept(socket)).await {
                                let identity_certificate = stream.get_ref().1.peer_certificates().and_then(|certificates| certificates.first()).cloned();
                                let identity = if let Some(certificate) = identity_certificate {
                                    let auth = context.authenticator.clone();
                                    let address = peer.ip();
                                    tokio::task::spawn_blocking(move || auth.identity_from_certificate(certificate.as_ref(), address, Listener::Restconf)).await.ok().and_then(Result::ok)
                                } else { None };
                                let service_router = app.layer(Extension(peer));
                                let service_router = if let Some(identity) = identity { service_router.layer(Extension(identity)) } else { service_router };
                                let service = hyper_util::service::TowerToHyperService::new(service_router);
                                if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                                    use tokio::io::AsyncReadExt;
                                    const PREFACE_H2: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                                    let mut stream = stream;
                                    let mut path_prefix = [0u8; 24];
                                    let preamble = tokio::time::timeout(
                                        limits.headers_read_timeout,
                                        stream.read_exact(&mut path_prefix),
                                    ).await;
                                    if !matches!(preamble, Ok(Ok(_))) || &path_prefix != PREFACE_H2 {
                                        return;
                                    }
                                    let io = hyper_util::rt::TokioIo::new(PrefixedFlow::new(stream, path_prefix.to_vec()));
                                    let mut builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                                    builder.http2()
                                        .timer(hyper_util::rt::TokioTimer::new())
                                        .keep_alive_interval(Some(limits.headers_read_timeout))
                                        .keep_alive_timeout(limits.headers_read_timeout);
                                    let _ = builder.serve_connection_with_upgrades(io, service).await;
                                } else {
                                    let io = hyper_util::rt::TokioIo::new(stream);
                                    let mut builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                                    builder.http1().timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(limits.headers_read_timeout);
                                    let _ = builder.serve_connection_with_upgrades(io, service).await;
                                }
                        }
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    });
    Ok(HttpsServer {
        address,
        stopping: tx,
        task,
    })
}

/// Configuration of the three listeners.
#[derive(Debug, Clone)]
pub struct ConfigListeners {
    /// HTTPS address.
    pub https_address: SocketAddr,
    /// Configuration TLS.
    pub tls: ConfigTls,
    /// NETCONF SSH.
    pub netconf: ConfigSsh,
    /// CLI SSH.
    pub cli: ConfigSsh,
}

/// Set of the three servers running.
#[derive(Debug)]
pub struct Listeners {
    https: HttpsServer,
    netconf: crate::netconf_server::session::SshServer,
    cli: crate::netconf_server::session::SshServer,
}
impl Listeners {
    /// HTTPS address actually listened on.
    pub fn https_address(&self) -> SocketAddr {
        self.https.local_address()
    }
    /// NETCONF address actually listened on.
    pub fn netconf_address(&self) -> SocketAddr {
        self.netconf.local_address()
    }
    /// CLI address actually listened on.
    pub fn cli_address(&self) -> SocketAddr {
        self.cli.local_address()
    }
    /// Stops the three listeners.
    pub async fn stop(self) {
        // At the same time: each one may wait for its sessions, and the total must stay short.
        tokio::join!(self.cli.stop(), self.netconf.stop(), self.https.stop());
    }
}

/// Starts HTTPS, NETCONF then CLI, and cleans up the listeners already open if a start fails.
pub async fn start_listeners(
    config: &ConfigListeners,
    context: Arc<ListenersContext>,
) -> Result<Listeners, NorthError> {
    let https = start_https(config.https_address, &config.tls, context.clone()).await?;
    let netconf = match crate::netconf_server::start(&config.netconf, context.clone()).await {
        Ok(s) => s,
        Err(e) => {
            https.stop().await;
            return Err(e);
        }
    };
    let cli = match crate::cli_interactive::start(&config.cli, context).await {
        Ok(s) => s,
        Err(e) => {
            netconf.stop().await;
            https.stop().await;
            return Err(e);
        }
    };
    Ok(Listeners {
        https,
        netconf,
        cli,
    })
}

#[cfg(test)]
mod tests {
    use super::{decoder_basic, decoder_bearer, is_discovery_path, not_authenticated, start_https};
    use crate::errors::NorthError;
    use crate::tls::{
        AccessAction, Authenticator, ConfigTls, Core, FutureCore, Identity, Listener,
        ListenerLimits, ListenersContext, Method,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn decode_basic_valid_and_refuses_entry_out_of_limit() {
        assert_eq!(
            decoder_basic("Basic YWxpY2U6c2VjcmV0"),
            Some(("alice".into(), "secret".into()))
        );
        assert!(decoder_basic(&format!("Basic {}", "A".repeat(1501))).is_none());
        assert_eq!(
            decoder_basic("bAsIc YWxpY2U6c2VjcmV0"),
            Some(("alice".into(), "secret".into()))
        );
        assert!(decoder_basic("Bearer YWxpY2U6c2VjcmV0").is_none());
    }

    #[test]
    fn decode_bearer_and_www_authenticate_challenge_respect_supports_bearer() {
        assert_eq!(
            decoder_bearer("Bearer eyJhbGciOiJFZERTQSJ9.e30.c2ln"),
            Some("eyJhbGciOiJFZERTQSJ9.e30.c2ln")
        );
        assert_eq!(decoder_bearer("bEaReR   tok.en.val  "), Some("tok.en.val"));
        assert!(decoder_bearer("Basic YWxpY2U6c2VjcmV0").is_none());
        assert!(decoder_bearer("Bearer   ").is_none());
        assert!(decoder_bearer("Bearer tok with spaces").is_none());
        assert!(
            decoder_bearer(&format!(
                "Bearer {}",
                "a".repeat(crate::aaa::oidc::MAX_JWT_BYTES + 1)
            ))
            .is_none()
        );

        let basic_only = not_authenticated(false);
        assert_eq!(
            basic_only
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok()),
            Some("Basic realm=\"RESTCONF\"")
        );
        let with_bearer = not_authenticated(true);
        assert_eq!(
            with_bearer
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer realm=\"RESTCONF\", Basic realm=\"RESTCONF\"")
        );
    }

    #[test]
    fn discovery_routes_exact_paths() {
        assert!(is_discovery_path(
            "/restconf/data/ietf-yang-library:yang-library"
        ));
        assert!(is_discovery_path(
            "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities"
        ));
        assert!(is_discovery_path(
            "/restconf/yang/ietf-interfaces@2018-02-20.yang"
        ));
        assert!(!is_discovery_path(
            "/restconf/data/example:interface=restconf-state"
        ));
        assert!(!is_discovery_path("/restconf/data/example:yang-library"));
    }

    struct HttpTestCore {
        schema: Arc<nos_yang::context::YangContext>,
    }

    fn unexpected_error<T: Send + 'static>() -> FutureCore<'static, T> {
        Box::pin(async {
            Err(NorthError::Usage {
                message: "unexpected call in the RESTCONF test".to_owned(),
            })
        })
    }

    impl Core for HttpTestCore {
        fn schema_server(&self) -> Arc<nos_yang::context::YangContext> {
            self.schema.clone()
        }
        fn schema_device(
            &self,
            _: &nos_store::engine::DeviceId,
        ) -> FutureCore<'_, Arc<nos_yang::context::YangContext>> {
            unexpected_error()
        }
        fn list_devices(&self) -> FutureCore<'_, Vec<nos_store::engine::DeviceId>> {
            unexpected_error()
        }
        fn read_config(
            &self,
            _: &Identity,
            _: crate::tls::Datastore,
            _: &crate::tls::NorthboundTarget,
            _: crate::tls::ReadVersion,
        ) -> FutureCore<'_, Option<nos_data::tree::DataTree>> {
            unexpected_error()
        }
        fn read_state(
            &self,
            _: &Identity,
            _: &crate::tls::NorthboundTarget,
        ) -> FutureCore<'_, Option<nos_data::tree::DataTree>> {
            unexpected_error()
        }
        fn prepare_plan(
            &self,
            _: &Identity,
            _: Vec<crate::tls::NorthboundModification>,
        ) -> FutureCore<'_, crate::tls::NorthPlan> {
            unexpected_error()
        }
        fn prepare_candidate_plan(&self, _: &Identity) -> FutureCore<'_, crate::tls::NorthPlan> {
            unexpected_error()
        }
        fn apply_plan(
            &self,
            _: &Identity,
            _: &crate::tls::NorthPlan,
            _: &crate::tls::NorthCommitOptions,
        ) -> FutureCore<'_, crate::tls::NorthboundCommitResult> {
            unexpected_error()
        }
        fn modify_candidate(
            &self,
            _: &Identity,
            _: Vec<crate::tls::NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn validate(&self, _: &Identity, _: crate::tls::Datastore) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn cancel_candidate(&self, _: &Identity) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn set_lock(&self, _: &Identity, _: crate::tls::Datastore) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn release_lock(&self, _: &Identity, _: crate::tls::Datastore) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn session_terminated(&self, _: u32) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn holding_lock(
            &self,
            _: crate::tls::Datastore,
        ) -> FutureCore<'_, Option<crate::tls::NorthboundLock>> {
            unexpected_error()
        }
        fn confirmation_state(&self) -> FutureCore<'_, Option<crate::tls::NorthConfirmationState>> {
            unexpected_error()
        }
        fn confirm(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn cancel_confirmation(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn execute_operation(
            &self,
            _: &Identity,
            _: Option<&nos_store::engine::DeviceId>,
            _: nos_data::codec_json::OperationTree,
        ) -> FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            unexpected_error()
        }
        fn source_module(&self, _: &str, _: Option<&str>) -> FutureCore<'_, String> {
            unexpected_error()
        }
        fn history_log(
            &self,
            _: &Identity,
            _: usize,
        ) -> FutureCore<'_, Vec<nos_store::history_log::CommitSummary>> {
            unexpected_error()
        }
        fn authorize(
            &self,
            _: &Identity,
            _: AccessAction,
            _: &crate::tls::NorthboundTarget,
        ) -> Result<(), NorthError> {
            Ok(())
        }
    }

    struct AuthHttpTest;

    impl Authenticator for AuthHttpTest {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if name == "alice" && password == "secret" {
                Ok(Identity::new_value(
                    name,
                    Method::Password,
                    address,
                    listener,
                ))
            } else {
                Err(NorthError::Authentication {
                    reason: "refused".to_owned(),
                })
            }
        }
        fn verify_public_key(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refused".to_owned(),
            })
        }
        fn identity_from_certificate(
            &self,
            _: &[u8],
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refused".to_owned(),
            })
        }
    }

    struct HttpsBench {
        server: super::HttpsServer,
        client: tokio_rustls::TlsConnector,
        client_h2: tokio_rustls::TlsConnector,
        paths: [std::path::PathBuf; 2],
    }

    async fn bench_https() -> HttpsBench {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("test certificate");
        let identifier = format!(
            "wp427-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let paths = [
            std::env::temp_dir().join(format!("{identifier}.pem")),
            std::env::temp_dir().join(format!("{identifier}.key")),
        ];
        std::fs::write(&paths[0], certificate.cert.pem()).expect("write test certificate");
        std::fs::write(&paths[1], certificate.signing_key.serialize_pem()).expect("write test key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&paths[0], std::fs::Permissions::from_mode(0o600))
                .expect("certificate permissions");
            std::fs::set_permissions(&paths[1], std::fs::Permissions::from_mode(0o600))
                .expect("key permissions");
        }
        let limits = ListenerLimits {
            headers_read_timeout: Duration::from_millis(200),
            ..ListenerLimits::default()
        };
        let schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("test schema"),
        );
        let context = Arc::new(ListenersContext::new(
            Arc::new(HttpTestCore { schema }),
            Arc::new(AuthHttpTest),
            limits,
        ));
        let server = start_https(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            &ConfigTls::new_value(paths[0].clone(), paths[1].clone()),
            context,
        )
        .await
        .expect("start HTTPS");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(certificate.cert.der().clone())
            .expect("test root");
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client_h2_config = client_config.clone();
        client_h2_config.alpn_protocols = vec![b"h2".to_vec()];
        HttpsBench {
            server,
            client: tokio_rustls::TlsConnector::from(Arc::new(client_config)),
            client_h2: tokio_rustls::TlsConnector::from(Arc::new(client_h2_config)),
            paths,
        }
    }

    #[tokio::test]
    async fn host_meta_rejects_post_without_reading_body_and_stays_public() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let bench = bench_https().await;
        let socket = tokio::net::TcpStream::connect(bench.server.local_address())
            .await
            .expect("TLS connection");
        let name =
            rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("TLS name");
        let mut flow = bench
            .client
            .connect(name, socket)
            .await
            .expect("TLS established");
        flow.write_all(b"POST /.well-known/host-meta HTTP/1.1\r\nHost: localhost\r\nContent-Length: 16777216\r\n\r\n").await.expect("send POST headers");
        let mut response = [0u8; 512];
        let size = tokio::time::timeout(Duration::from_secs(2), flow.read(&mut response))
            .await
            .expect("response before body")
            .expect("reading response");
        assert!(
            std::str::from_utf8(&response[..size])
                .expect("HTTP response UTF-8")
                .starts_with("HTTP/1.1 405")
        );

        let socket = tokio::net::TcpStream::connect(bench.server.local_address())
            .await
            .expect("second TLS connection");
        let name =
            rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("TLS name");
        let mut flow = bench
            .client
            .connect(name, socket)
            .await
            .expect("TLS established");
        flow.write_all(
            b"GET /.well-known/host-meta HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("send public GET");
        let size = tokio::time::timeout(Duration::from_secs(2), flow.read(&mut response))
            .await
            .expect("GET response")
            .expect("reading response");
        assert!(
            std::str::from_utf8(&response[..size])
                .expect("HTTP response UTF-8")
                .starts_with("HTTP/1.1 200")
        );
        bench.server.stop().await;
        for path in &bench.paths {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Sends one `POST` with a JSON body over TLS and returns the whole raw response.
    async fn post_json(bench: &HttpsBench, path: &str, body: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = tokio::net::TcpStream::connect(bench.server.local_address())
            .await
            .expect("TLS connection");
        let name =
            rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("TLS name");
        let mut flow = bench
            .client
            .connect(name, socket)
            .await
            .expect("TLS established");
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        flow.write_all(request.as_bytes()).await.expect("send POST");
        let mut raw = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), flow.read_to_end(&mut raw))
            .await
            .expect("response in time");
        String::from_utf8_lossy(&raw).into_owned()
    }

    #[tokio::test]
    async fn jsonrpc_is_mounted_on_the_https_listener() {
        let bench = bench_https().await;
        let login = post_json(
            &bench,
            "/jsonrpc",
            r#"{"jsonrpc":"2.0","id":1,"method":"login","params":{"user":"alice","passwd":"secret"}}"#,
        )
        .await;
        assert!(login.starts_with("HTTP/1.1 200"), "{login}");
        assert!(login.to_lowercase().contains("set-cookie"), "{login}");
        assert!(login.contains("\"result\""), "{login}");
        let refused = post_json(
            &bench,
            "/jsonrpc",
            r#"{"jsonrpc":"2.0","id":2,"method":"login","params":{"user":"alice","passwd":"wrong"}}"#,
        )
        .await;
        assert!(refused.contains("\"error\""), "{refused}");
        assert!(!refused.to_lowercase().contains("set-cookie"), "{refused}");
        bench.server.stop().await;
        for path in &bench.paths {
            let _ = std::fs::remove_file(path);
        }
    }

    #[tokio::test]
    async fn core_dummy_refuses_unused_calls() {
        let schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("test schema"),
        );
        let core = HttpTestCore {
            schema: schema.clone(),
        };
        let identity = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Listener::Restconf,
        );
        let target = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        let device = nos_store::engine::DeviceId::new("r1").expect("test device");
        assert!(
            core.schema_server()
                .fingerprint()
                .bytes()
                .iter()
                .any(|o| *o != 0)
        );
        assert!(core.schema_device(&device).await.is_err());
        assert!(core.list_devices().await.is_err());
        assert!(
            core.read_config(
                &identity,
                crate::tls::Datastore::Running,
                &target,
                crate::tls::ReadVersion::Current
            )
            .await
            .is_err()
        );
        assert!(core.read_state(&identity, &target).await.is_err());
        assert!(core.prepare_plan(&identity, Vec::new()).await.is_err());
        assert!(core.prepare_candidate_plan(&identity).await.is_err());
        assert!(core.modify_candidate(&identity, Vec::new()).await.is_err());
        assert!(
            core.validate(&identity, crate::tls::Datastore::Running)
                .await
                .is_err()
        );
        assert!(core.cancel_candidate(&identity).await.is_err());
        assert!(
            core.set_lock(&identity, crate::tls::Datastore::Running)
                .await
                .is_err()
        );
        assert!(
            core.release_lock(&identity, crate::tls::Datastore::Running)
                .await
                .is_err()
        );
        assert!(core.session_terminated(1).await.is_err());
        assert!(
            core.holding_lock(crate::tls::Datastore::Running)
                .await
                .is_err()
        );
        assert!(core.confirmation_state().await.is_err());
        assert!(core.confirm(&identity, None).await.is_err());
        assert!(core.cancel_confirmation(&identity, None).await.is_err());
        let operation = nos_data::codec_json::OperationTree {
            schema,
            operation: nos_data::path::DataPath::root(),
            direction: nos_data::codec_json::OperationDirection::Entry,
            nodes: Vec::new(),
        };
        assert!(
            core.execute_operation(&identity, None, operation)
                .await
                .is_err()
        );
        assert!(core.source_module("test", None).await.is_err());
        assert!(core.history_log(&identity, 1).await.is_err());
        assert!(
            core.authorize(&identity, AccessAction::Read, &target)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn http2_tls_alpn_guards_idle_connection_until_ping_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bench = bench_https().await;
        let socket = tokio::net::TcpStream::connect(bench.server.local_address())
            .await
            .expect("h2 connection inactive");
        let name =
            rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("TLS name");
        let mut flow = bench
            .client_h2
            .connect(name, socket)
            .await
            .expect("TLS h2 inactive");
        assert_eq!(flow.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        flow.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .expect("preface and SETTINGS h2");
        let mut data = [0u8; 1024];
        let mut closed = false;
        let start = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match flow.read(&mut data).await {
                    Ok(0) | Err(_) => {
                        closed = true;
                        break;
                    }
                    Ok(_) => {}
                }
            }
        })
        .await
        .expect("h2 closure after ping timeout");
        assert!(
            closed,
            "the server must close the h2 peer without ACK to the ping"
        );
        assert!(
            start.elapsed() >= Duration::from_millis(300),
            "the server closed before the configured keep-alive timeout"
        );
        bench.server.stop().await;
        for path in &bench.paths {
            let _ = std::fs::remove_file(path);
        }
    }

    struct StatefulHttpCore {
        schema: Arc<nos_yang::context::YangContext>,
        running: std::sync::Mutex<nos_data::tree::DataTree>,
    }

    impl StatefulHttpCore {
        fn new() -> Self {
            let schema = Arc::new(
                nos_yang::context::ContextBuilder::new()
                    .add_module_text(
                        r#"module ex {
                          yang-version 1.1;
                          namespace "urn:nos:test:ex-h2";
                          prefix ex;
                          container top {
                            leaf name { type string; }
                            leaf secret { type string; }
                          }
                        }"#,
                        nos_yang::context::FormatSource::Yang,
                    )
                    .expect("test module")
                    .compile()
                    .expect("test schema"),
            );
            let running = nos_data::tree::DataTree::new(schema.clone());
            Self {
                schema,
                running: std::sync::Mutex::new(running),
            }
        }
    }

    impl Core for StatefulHttpCore {
        fn schema_server(&self) -> Arc<nos_yang::context::YangContext> {
            self.schema.clone()
        }
        fn schema_device(
            &self,
            _: &nos_store::engine::DeviceId,
        ) -> FutureCore<'_, Arc<nos_yang::context::YangContext>> {
            unexpected_error()
        }
        fn list_devices(&self) -> FutureCore<'_, Vec<nos_store::engine::DeviceId>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn read_config(
            &self,
            _: &Identity,
            _: crate::tls::Datastore,
            target: &crate::tls::NorthboundTarget,
            _: crate::tls::ReadVersion,
        ) -> FutureCore<'_, Option<nos_data::tree::DataTree>> {
            let tree = self.running.lock().expect("running lock").clone();
            let result = match target {
                crate::tls::NorthboundTarget::Server(p) if p.is_root() => Some(tree),
                crate::tls::NorthboundTarget::Server(p) => tree
                    .obtain(p)
                    .map(|_| tree.extract(std::slice::from_ref(p))),
                crate::tls::NorthboundTarget::Device { .. } => None,
            };
            Box::pin(async move { Ok(result) })
        }
        fn read_state(
            &self,
            _: &Identity,
            _: &crate::tls::NorthboundTarget,
        ) -> FutureCore<'_, Option<nos_data::tree::DataTree>> {
            Box::pin(async { Ok(None) })
        }
        fn prepare_plan(
            &self,
            _: &Identity,
            modifications: Vec<crate::tls::NorthboundModification>,
        ) -> FutureCore<'_, crate::tls::NorthPlan> {
            let base = self.running.lock().expect("running lock").clone();
            let mut desired = base.clone();
            for m in modifications {
                if let nos_txn::plan::ModificationTarget::Wanted(tree) = m.target {
                    desired = tree;
                }
            }
            let difference = nos_data::diff::diff(&base, &desired).expect("diff");
            let empty = base == desired;
            let device = nos_store::engine::DeviceId::new("r1").expect("device id");
            let fingerprint = nos_txn::plan::PlanFingerprint::from_bytes([7u8; 32]);
            let plan = nos_txn::plan::Plan {
                id: nos_txn::tracked::IdTransaction::new(),
                device: device.clone(),
                version_base: nos_store::engine::CommitNumber(0),
                target: nos_data::tree::IdDatastore::Running,
                difference,
                desired,
                revision_sent: nos_data::merge::Edition {
                    schema: self.schema.clone(),
                    roots: Vec::new(),
                },
                load: Vec::new(),
                steps: Vec::new(),
                fingerprint,
                default_operation: nos_data::merge::DefaultOperation::Merge,
                fingerprint_schema: self.schema.fingerprint(),
                defaults_mode: nos_data::defaults::DefaultMode::Explicit,
            };
            Box::pin(async move {
                Ok(crate::tls::NorthPlan {
                    plan,
                    fingerprint,
                    devices: vec![device],
                    empty,
                })
            })
        }
        fn prepare_candidate_plan(&self, _: &Identity) -> FutureCore<'_, crate::tls::NorthPlan> {
            unexpected_error()
        }
        fn apply_plan(
            &self,
            _: &Identity,
            plan: &crate::tls::NorthPlan,
            options: &crate::tls::NorthCommitOptions,
        ) -> FutureCore<'_, crate::tls::NorthboundCommitResult> {
            if !options.without_effect {
                *self.running.lock().expect("running lock") = plan.plan.desired.clone();
            }
            let id = plan.plan.id;
            Box::pin(async move {
                Ok(crate::tls::NorthboundCommitResult {
                    transaction: id,
                    queue_id: None,
                    version: Some(nos_store::engine::CommitNumber(1)),
                    plan_text: None,
                })
            })
        }
        fn modify_candidate(
            &self,
            _: &Identity,
            _: Vec<crate::tls::NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn validate(&self, _: &Identity, _: crate::tls::Datastore) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn cancel_candidate(&self, _: &Identity) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn set_lock(&self, _: &Identity, _: crate::tls::Datastore) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn release_lock(&self, _: &Identity, _: crate::tls::Datastore) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn session_terminated(&self, _: u32) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn holding_lock(
            &self,
            _: crate::tls::Datastore,
        ) -> FutureCore<'_, Option<crate::tls::NorthboundLock>> {
            Box::pin(async { Ok(None) })
        }
        fn confirmation_state(&self) -> FutureCore<'_, Option<crate::tls::NorthConfirmationState>> {
            Box::pin(async { Ok(None) })
        }
        fn confirm(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn cancel_confirmation(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
            unexpected_error()
        }
        fn execute_operation(
            &self,
            _: &Identity,
            _: Option<&nos_store::engine::DeviceId>,
            _: nos_data::codec_json::OperationTree,
        ) -> FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            unexpected_error()
        }
        fn source_module(&self, _: &str, _: Option<&str>) -> FutureCore<'_, String> {
            unexpected_error()
        }
        fn history_log(
            &self,
            _: &Identity,
            _: usize,
        ) -> FutureCore<'_, Vec<nos_store::history_log::CommitSummary>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn authorize(
            &self,
            _: &Identity,
            _: AccessAction,
            target: &crate::tls::NorthboundTarget,
        ) -> Result<(), NorthError> {
            if target.path().to_string() == "/ex:top/secret" {
                Err(NorthError::Protocol {
                    error_type: crate::errors::ErrorType::Application,
                    label: crate::errors::ErrorLabel::AccessDenied,
                    path: None,
                    message: "access denied".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            } else {
                Ok(())
            }
        }
    }

    async fn bench_https_stateful() -> HttpsBench {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("test certificate");
        let identifier = format!(
            "wp427-stateful-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let paths = [
            std::env::temp_dir().join(format!("{identifier}.pem")),
            std::env::temp_dir().join(format!("{identifier}.key")),
        ];
        std::fs::write(&paths[0], certificate.cert.pem()).expect("write test certificate");
        std::fs::write(&paths[1], certificate.signing_key.serialize_pem()).expect("write test key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&paths[0], std::fs::Permissions::from_mode(0o600))
                .expect("certificate permissions");
            std::fs::set_permissions(&paths[1], std::fs::Permissions::from_mode(0o600))
                .expect("key permissions");
        }
        let context = Arc::new(ListenersContext::new(
            Arc::new(StatefulHttpCore::new()),
            Arc::new(AuthHttpTest),
            ListenerLimits::default(),
        ));
        let server = start_https(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            &ConfigTls::new_value(paths[0].clone(), paths[1].clone()),
            context,
        )
        .await
        .expect("start HTTPS");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(certificate.cert.der().clone())
            .expect("test root");
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client_h2_config = client_config.clone();
        client_h2_config.alpn_protocols = vec![b"h2".to_vec()];
        HttpsBench {
            server,
            client: tokio_rustls::TlsConnector::from(Arc::new(client_config)),
            client_h2: tokio_rustls::TlsConnector::from(Arc::new(client_h2_config)),
            paths,
        }
    }

    fn encode_h2_literal_headers(headers: &[(&str, &str)]) -> Vec<u8> {
        let mut block = Vec::new();
        for (name, value) in headers {
            block.push(0x00);
            block.push(u8::try_from(name.len()).expect("short header name"));
            block.extend_from_slice(name.as_bytes());
            block.push(u8::try_from(value.len()).expect("short header value"));
            block.extend_from_slice(value.as_bytes());
        }
        block
    }

    fn encode_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut frame = Vec::with_capacity(9 + len);
        frame.push(((len >> 16) & 0xff) as u8);
        frame.push(((len >> 8) & 0xff) as u8);
        frame.push((len & 0xff) as u8);
        frame.push(frame_type);
        frame.push(flags);
        frame.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn decode_hpack_status(mut block: &[u8]) -> Option<u16> {
        while let Some(&first) = block.first() {
            if (first & 0xe0) == 0x20 {
                // Dynamic table size update (5-bit prefix).
                let mut idx = 1;
                if (first & 0x1f) == 0x1f {
                    while idx < block.len() && (block[idx] & 0x80) != 0 {
                        idx += 1;
                    }
                    idx += 1;
                }
                block = block.get(idx..)?;
                continue;
            }
            return match first {
                0x88 => Some(200),
                0x89 => Some(204),
                0x8a => Some(206),
                0x8b => Some(304),
                0x8c => Some(400),
                0x8d => Some(404),
                0x8e => Some(500),
                0x48 | 0x08 | 0x18 => {
                    let len_byte = *block.get(1)?;
                    let huffman = (len_byte & 0x80) != 0;
                    let len = usize::from(len_byte & 0x7f);
                    let raw = block.get(2..2 + len)?;
                    if !huffman {
                        std::str::from_utf8(raw).ok()?.parse().ok()
                    } else {
                        let mut bits = 0u32;
                        let mut nbits = 0u8;
                        let mut digits = String::new();
                        for &byte in raw {
                            bits = (bits << 8) | u32::from(byte);
                            nbits += 8;
                            while nbits >= 5 {
                                let top5 = (bits >> (nbits - 5)) & 0x1f;
                                if top5 <= 2 {
                                    digits.push(char::from(b'0' + top5 as u8));
                                    nbits -= 5;
                                    bits &= (1u32 << nbits) - 1;
                                } else if nbits >= 6 {
                                    let top6 = (bits >> (nbits - 6)) & 0x3f;
                                    if (0x19..=0x1f).contains(&top6) {
                                        digits.push(char::from(b'3' + (top6 - 0x19) as u8));
                                        nbits -= 6;
                                        bits &= (1u32 << nbits) - 1;
                                    } else {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                        digits.parse().ok()
                    }
                }
                _ => None,
            };
        }
        None
    }

    async fn read_h2_stream_response<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        flow: &mut S,
        expected_stream: u32,
    ) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut status = None;
        let mut data = Vec::new();
        loop {
            let mut header = [0u8; 9];
            tokio::time::timeout(Duration::from_secs(3), flow.read_exact(&mut header))
                .await
                .expect("h2 frame timeout")
                .expect("h2 frame header");
            let len = (usize::from(header[0]) << 16)
                | (usize::from(header[1]) << 8)
                | usize::from(header[2]);
            let frame_type = header[3];
            let flags = header[4];
            let stream_id =
                u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
            let mut payload = vec![0u8; len];
            if len > 0 {
                tokio::time::timeout(Duration::from_secs(3), flow.read_exact(&mut payload))
                    .await
                    .expect("h2 payload timeout")
                    .expect("h2 frame payload");
            }
            if frame_type == 0x04 && (flags & 0x01) == 0 {
                flow.write_all(&encode_h2_frame(0x04, 0x01, 0, &[]))
                    .await
                    .expect("send SETTINGS ACK");
            } else if frame_type == 0x06 && (flags & 0x01) == 0 {
                flow.write_all(&encode_h2_frame(0x06, 0x01, 0, &payload))
                    .await
                    .expect("send PING ACK");
            } else if stream_id == expected_stream {
                if frame_type == 0x01 && status.is_none() {
                    let slice = if (flags & 0x20) != 0 {
                        &payload[5..]
                    } else {
                        &payload[..]
                    };
                    status = decode_hpack_status(slice);
                } else if frame_type == 0x00 {
                    data.extend_from_slice(&payload);
                }
                if (flags & 0x01) != 0 {
                    break;
                }
            }
        }
        (
            status.expect("decoded HTTP/2 :status"),
            String::from_utf8_lossy(&data).into_owned(),
        )
    }

    #[tokio::test]
    async fn http2_tls_alpn_restconf_put_get_and_nacm_403_succeed() {
        use tokio::io::AsyncWriteExt;

        let bench = bench_https_stateful().await;
        let authority = format!("localhost:{}", bench.server.local_address().port());
        let socket = tokio::net::TcpStream::connect(bench.server.local_address())
            .await
            .expect("h2 TCP connection");
        let name =
            rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("TLS name");
        let mut flow = bench
            .client_h2
            .connect(name, socket)
            .await
            .expect("TLS h2 connection");
        assert_eq!(flow.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

        flow.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .expect("h2 preface");
        flow.write_all(&encode_h2_frame(0x04, 0x00, 0, &[]))
            .await
            .expect("h2 client SETTINGS");

        // 1. Stream 1: PUT creating `/restconf/data/ex:top/name` over HTTP/2 -> 201 Created.
        let put_create_headers = encode_h2_literal_headers(&[
            (":method", "PUT"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/restconf/data/ex:top/name"),
            ("authorization", "Basic YWxpY2U6c2VjcmV0"),
            ("content-type", "application/yang-data+json"),
            ("accept", "application/yang-data+json"),
        ]);
        let put_create_body = br#"{"ex:name":"h2-created"}"#;
        flow.write_all(&encode_h2_frame(0x01, 0x04, 1, &put_create_headers))
            .await
            .expect("send PUT create HEADERS");
        flow.write_all(&encode_h2_frame(0x00, 0x01, 1, put_create_body))
            .await
            .expect("send PUT create DATA");
        let (put_create_status, put_create_resp) = read_h2_stream_response(&mut flow, 1).await;
        assert_eq!(put_create_status, 201, "{put_create_resp}");

        // 2. Stream 3: PUT updating `/restconf/data/ex:top/name` over HTTP/2 -> 204 No Content.
        let put_update_body = br#"{"ex:name":"h2-updated"}"#;
        flow.write_all(&encode_h2_frame(0x01, 0x04, 3, &put_create_headers))
            .await
            .expect("send PUT update HEADERS");
        flow.write_all(&encode_h2_frame(0x00, 0x01, 3, put_update_body))
            .await
            .expect("send PUT update DATA");
        let (put_update_status, put_update_resp) = read_h2_stream_response(&mut flow, 3).await;
        assert_eq!(put_update_status, 204, "{put_update_resp}");

        // 3. Stream 5: GET `/restconf/data/ex:top/name?content=config` over HTTP/2 -> 200 OK.
        let get_headers = encode_h2_literal_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/restconf/data/ex:top/name?content=config"),
            ("authorization", "Basic YWxpY2U6c2VjcmV0"),
            ("accept", "application/yang-data+json"),
        ]);
        flow.write_all(&encode_h2_frame(0x01, 0x05, 5, &get_headers))
            .await
            .expect("send GET HEADERS");
        let (get_status, get_body) = read_h2_stream_response(&mut flow, 5).await;
        assert_eq!(get_status, 200, "{get_body}");
        assert!(get_body.contains("h2-updated"), "{get_body}");

        // 4. Stream 7: GET `/restconf/data/ex:top/secret` denied by NACM -> 403 access-denied
        //    (not overwritten into 404 target unavailable by process_http).
        let denied_headers = encode_h2_literal_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", "/restconf/data/ex:top/secret"),
            ("authorization", "Basic YWxpY2U6c2VjcmV0"),
            ("accept", "application/yang-data+json"),
        ]);
        flow.write_all(&encode_h2_frame(0x01, 0x05, 7, &denied_headers))
            .await
            .expect("send denied GET HEADERS");
        let (denied_status, denied_body) = read_h2_stream_response(&mut flow, 7).await;
        assert_eq!(denied_status, 403, "{denied_body}");
        assert!(denied_body.contains("access-denied"), "{denied_body}");
        assert!(!denied_body.contains("target unavailable"), "{denied_body}");

        bench.server.stop().await;
        for path in &bench.paths {
            let _ = std::fs::remove_file(path);
        }
    }
}
