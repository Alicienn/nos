//! Serveur RESTCONF (RFC 8040).

pub mod discovery;
pub mod data;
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
use crate::tls::{self, ConfigTls, ListenersContext, Identity, Listener};
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Extension, Router};

/// Construit le routeur RESTCONF, qui partage les gestionnaires de découverte, données et opérations.
pub fn router(context: Arc<ListenersContext>) -> Router {
    Router::new()
        .fallback(any(process_http))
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

    // La ressource publique ne dépend ni de l'identité ni du corps. Répondre ici empêche un
    // client anonyme de retenir un permis HTTPS pendant la lecture d'un corps lent ou volumineux.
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

    let identity = if host_meta {
        None
    } else if let Some(Extension(identity)) = identity_certificate {
        Some(identity)
    } else {
        let Some((name, password)) = request
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(decoder_basic)
        else {
            return not_authenticated();
        };
        let auth = context.authenticator.clone();
        let client = client_address.map_or(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            |Extension(v)| v.ip(),
        );
        match tokio::task::spawn_blocking(move || {
            auth.verify_password(&name, &password, client, Listener::Restconf)
        })
        .await
        {
            Ok(Ok(id)) => Some(id),
            _ => return not_authenticated(),
        }
    };

    let (parts, body) = request.into_parts();
    let maximum = context.limits.message_max_size;
    let body = match tokio::time::timeout(
        context.limits.body_read_timeout,
        to_bytes(body, maximum),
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
    let Some(identity) = identity else {
        return public_discovery_response(&parts.uri, false);
    };
    let Some(method) = request::HttpMethod::from_text(parts.method.as_str()) else {
        let mut response = http_error(
            NorthError::Usage {
                message: "méthode HTTP non prise en charge".into(),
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
    let uri = if path == "/restconf/data/ietf-restconf-monitoring:restconf-state" {
        "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities".to_owned()
    } else {
        parts.uri.to_string()
    };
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
                message: "chemin RESTCONF inconnu".into(),
            },
            SituationHttp::General,
            data::BodyFormat::Json,
        );
        r.status = 404;
        r
    };
    if is_data_document && matches!(response.status, 403 | 404) {
        return response_invisible_target();
    }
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
    let mut r =
        data::error_response(&error, SituationHttp::General, data::BodyFormat::Json);
    r.status = status;
    to_http(r)
}

/// Réponse canonique pour une cible absente ou masquée par NACM.
///
/// Les deux cas passent par cette même construction afin d'avoir le même statut, corps et en-têtes
/// visibles (RFC 8341 §5). L'appelant ne fournit ni chemin ni identifiant à cette fonction.
pub fn response_invisible_target() -> Response {
    let error = NorthError::Protocol {
        error_type: crate::errors::ErrorType::Application,
        label: crate::errors::ErrorLabel::InvalidValue,
        path: None,
        message: "cible indisponible".to_owned(),
        app_tag: None,
        info: Vec::new(),
    };
    let mut response =
        data::error_response(&error, SituationHttp::General, data::BodyFormat::Json);
    response.status = 404;
    to_http(response)
}

fn not_authenticated() -> Response {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", "Basic realm=\"RESTCONF\"")
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response())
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

/// Serveur HTTPS RESTCONF en cours d'exécution.
#[derive(Debug)]
pub struct HttpsServer {
    address: SocketAddr,
    stopping: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}
impl HttpsServer {
    /// Adresse réellement écoutée.
    pub fn local_address(&self) -> SocketAddr {
        self.address
    }
    /// Arrête l'écoute et termine les connexions en cours.
    pub async fn stop(self) {
        let _ = self.stopping.send(());
        let _ = tokio::time::timeout(Duration::from_secs(10), self.task).await;
    }
}

/// Démarre le serveur HTTPS avec TLS obligatoire.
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
            reason: format!("restconf : impossible d'écouter sur {address} : {e}"),
        })?;
    let address = listener.local_addr().map_err(|e| NorthError::Tls {
        reason: format!("restconf : adresse d'écoute indisponible : {e}"),
    })?;
    let app = router(context.clone());
    let max_connections = Arc::new(tokio::sync::Semaphore::new(
        context.limits.max_https_connections,
    ));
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
                    // Sans TCP_NODELAY, Nagle et l'ACK retardé ajoutent ~40 ms par échange (WP530).
                    if socket.set_nodelay(true).is_err() {
                        continue;
                    }
                    let acceptor = acceptor.clone();
                    let app = app.clone();
                    let context = context.clone();
                    let limits = limits.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        if let Ok(Ok(stream)) = tokio::time::timeout(limits.handshake_timeout, acceptor.accept(socket)).await {
                                let client_address = Extension(peer);
                                let identity_certificate = stream.get_ref().1.peer_certificates().and_then(|certificates| certificates.first()).cloned();
                                let identity = if let Some(certificate) = identity_certificate {
                                    let auth = context.authenticator.clone();
                                    let address = peer.ip();
                                    tokio::task::spawn_blocking(move || auth.identity_from_certificate(certificate.as_ref(), address, Listener::Restconf)).await.ok().and_then(Result::ok)
                                } else { None };
                                let service_router = app.layer(Extension(client_address));
                                let service_router = if let Some(identity) = identity { service_router.layer(Extension(identity)) } else { service_router };
                                let service = hyper_util::service::TowerToHyperService::new(service_router);
                                if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                                    use tokio::io::AsyncReadExt;
                                    const PREFACE_H2: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                                    let mut stream = stream;
                                    let mut path_prefix = [0u8; 24];
                                    let preambule = tokio::time::timeout(
                                        limits.headers_read_timeout,
                                        stream.read_exact(&mut path_prefix),
                                    ).await;
                                    if !matches!(preambule, Ok(Ok(_))) || &path_prefix != PREFACE_H2 {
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

/// Configuration des trois portes d'entrée.
#[derive(Debug, Clone)]
pub struct ConfigListeners {
    /// Adresse HTTPS.
    pub https_address: SocketAddr,
    /// Configuration TLS.
    pub tls: ConfigTls,
    /// NETCONF SSH.
    pub netconf: ConfigSsh,
    /// CLI SSH.
    pub cli: ConfigSsh,
}

/// Ensemble des trois serveurs en cours d'exécution.
#[derive(Debug)]
pub struct Listeners {
    https: HttpsServer,
    netconf: crate::netconf_server::session::SshServer,
    cli: crate::netconf_server::session::SshServer,
}
impl Listeners {
    /// Adresse HTTPS effectivement écoutée.
    pub fn https_address(&self) -> SocketAddr {
        self.https.local_address()
    }
    /// Adresse NETCONF effectivement écoutée.
    pub fn netconf_address(&self) -> SocketAddr {
        self.netconf.local_address()
    }
    /// Adresse CLI effectivement écoutée.
    pub fn cli_address(&self) -> SocketAddr {
        self.cli.local_address()
    }
    /// Arrête les trois portes.
    pub async fn stop(self) {
        self.cli.stop().await;
        self.netconf.stop().await;
        self.https.stop().await;
    }
}

/// Démarre HTTPS, NETCONF puis CLI, et nettoie les portes déjà ouvertes si un démarrage échoue.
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
    use super::{decoder_basic, start_https, is_discovery_path};
    use crate::errors::NorthError;
    use crate::tls::{
        AccessAction, Authenticator, Core, ConfigTls, ListenersContext, FutureCore, Identity,
        ListenerLimits, Method, Listener,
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
        assert!(!is_discovery_path(
            "/restconf/data/example:yang-library"
        ));
    }

    struct HttpTestCore {
        schema: Arc<nos_yang::context::YangContext>,
    }

    fn unexpected_error<T: Send + 'static>() -> FutureCore<'static, T> {
        Box::pin(async {
            Err(NorthError::Usage {
                message: "appel inattendu dans le test RESTCONF".to_owned(),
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
                Ok(Identity::new_value(name, Method::Password, address, listener))
            } else {
                Err(NorthError::Authentication {
                    reason: "refusé".to_owned(),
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
                reason: "refusé".to_owned(),
            })
        }
        fn identity_from_certificate(
            &self,
            _: &[u8],
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refusé".to_owned(),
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
            .expect("certificat test");
        let identifier = format!(
            "wp427-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("horloge")
                .as_nanos()
        );
        let paths = [
            std::env::temp_dir().join(format!("{identifier}.pem")),
            std::env::temp_dir().join(format!("{identifier}.key")),
        ];
        std::fs::write(&paths[0], certificate.cert.pem()).expect("écrire certificat test");
        std::fs::write(&paths[1], certificate.signing_key.serialize_pem())
            .expect("écrire clé test");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&paths[0], std::fs::Permissions::from_mode(0o600))
                .expect("permissions certificat");
            std::fs::set_permissions(&paths[1], std::fs::Permissions::from_mode(0o600))
                .expect("permissions clé");
        }
        let limits = ListenerLimits {
            headers_read_timeout: Duration::from_millis(200),
            ..ListenerLimits::default()
        };
        let schema = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("schéma test"),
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
        .expect("démarrer HTTPS");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(certificate.cert.der().clone())
            .expect("racine test");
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
            .expect("connexion TLS");
        let name = rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("nom TLS");
        let mut flow = bench.client.connect(name, socket).await.expect("TLS établi");
        flow.write_all(b"POST /.well-known/host-meta HTTP/1.1\r\nHost: localhost\r\nContent-Length: 16777216\r\n\r\n").await.expect("envoyer en-têtes POST");
        let mut response = [0u8; 512];
        let size = tokio::time::timeout(Duration::from_secs(2), flow.read(&mut response))
            .await
            .expect("réponse avant corps")
            .expect("lecture réponse");
        assert!(
            std::str::from_utf8(&response[..size])
                .expect("réponse HTTP UTF-8")
                .starts_with("HTTP/1.1 405")
        );

        let socket = tokio::net::TcpStream::connect(bench.server.local_address())
            .await
            .expect("seconde connexion TLS");
        let name = rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("nom TLS");
        let mut flow = bench.client.connect(name, socket).await.expect("TLS établi");
        flow.write_all(
            b"GET /.well-known/host-meta HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("envoyer GET public");
        let size = tokio::time::timeout(Duration::from_secs(2), flow.read(&mut response))
            .await
            .expect("réponse GET")
            .expect("lecture réponse");
        assert!(
            std::str::from_utf8(&response[..size])
                .expect("réponse HTTP UTF-8")
                .starts_with("HTTP/1.1 200")
        );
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
                .expect("schéma test"),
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
        let device = nos_store::engine::DeviceId::new("r1").expect("équipement test");
        assert!(
            core
                .schema_server()
                .fingerprint()
                .bytes()
                .iter()
                .any(|o| *o != 0)
        );
        assert!(core.schema_device(&device).await.is_err());
        assert!(core.list_devices().await.is_err());
        assert!(
            core
                .read_config(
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
        assert!(
            core
                .modify_candidate(&identity, Vec::new())
                .await
                .is_err()
        );
        assert!(
            core
                .validate(&identity, crate::tls::Datastore::Running)
                .await
                .is_err()
        );
        assert!(core.cancel_candidate(&identity).await.is_err());
        assert!(
            core
                .set_lock(&identity, crate::tls::Datastore::Running)
                .await
                .is_err()
        );
        assert!(
            core
                .release_lock(&identity, crate::tls::Datastore::Running)
                .await
                .is_err()
        );
        assert!(core.session_terminated(1).await.is_err());
        assert!(
            core
                .holding_lock(crate::tls::Datastore::Running)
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
            core
                .execute_operation(&identity, None, operation)
                .await
                .is_err()
        );
        assert!(core.source_module("test", None).await.is_err());
        assert!(core.history_log(&identity, 1).await.is_err());
        assert!(
            core
                .authorize(&identity, AccessAction::Read, &target)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn http2_tls_alpn_guards_idle_connection_until_ping_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bench = bench_https().await;
        let socket = tokio::net::TcpStream::connect(bench.server.local_address())
            .await
            .expect("connexion h2 inactive");
        let name = rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("nom TLS");
        let mut flow = bench
            .client_h2
            .connect(name, socket)
            .await
            .expect("TLS h2 inactif");
        assert_eq!(flow.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        flow.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .expect("préface et SETTINGS h2");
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
        .expect("fermeture h2 après délai de ping");
        assert!(closed, "le serveur doit fermer le pair h2 sans ACK au ping");
        assert!(
            start.elapsed() >= Duration::from_millis(300),
            "le serveur a fermé avant le délai keep-alive configuré"
        );
        bench.server.stop().await;
        for path in &bench.paths {
            let _ = std::fs::remove_file(path);
        }
    }
}
