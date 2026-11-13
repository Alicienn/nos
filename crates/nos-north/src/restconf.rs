//! Serveur RESTCONF (RFC 8040).

pub mod decouverte;
pub mod donnees;
pub mod evenements;
pub mod operations;
pub mod requete;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::erreurs::{ErreurNord, SituationHttp};
use crate::netconf_serveur::session::ConfigSsh;
use crate::tls::{self, ConfigTls, ContextePortes, Identite, Porte};
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Extension, Router};

/// Construit le routeur RESTCONF, qui partage les gestionnaires de découverte, données et opérations.
pub fn routeur(contexte: Arc<ContextePortes>) -> Router {
    Router::new()
        .fallback(any(traiter_http))
        .layer(Extension(contexte.clone()))
        .layer(middleware::from_fn_with_state(
            contexte,
            appliquer_delai_requete,
        ))
}

async fn appliquer_delai_requete(
    State(contexte): State<Arc<ContextePortes>>,
    requete: Request,
    suivant: Next,
) -> Response {
    match tokio::time::timeout(contexte.limites.duree_requete_max, suivant.run(requete)).await {
        Ok(reponse) => reponse,
        Err(_) => erreur_http(
            ErreurNord::Limite {
                limite: "duree-requete".to_owned(),
                maximum: contexte
                    .limites
                    .duree_requete_max
                    .as_millis()
                    .min(u64::MAX as u128) as u64,
            },
            408,
        ),
    }
}

struct FluxAvecPrefixe<T> {
    flux: T,
    prefixe: Vec<u8>,
    position: usize,
}

impl<T> FluxAvecPrefixe<T> {
    fn nouveau(flux: T, prefixe: Vec<u8>) -> Self {
        Self {
            flux,
            prefixe,
            position: 0,
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for FluxAvecPrefixe<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.position < self.prefixe.len() {
            let fin = self
                .prefixe
                .len()
                .min(self.position.saturating_add(buf.remaining()));
            buf.put_slice(&self.prefixe[self.position..fin]);
            self.position = fin;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.flux).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for FluxAvecPrefixe<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.flux).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.flux).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.flux).poll_shutdown(cx)
    }
}

async fn traiter_http(
    Extension(contexte): Extension<Arc<ContextePortes>>,
    identite_certificat: Option<Extension<Identite>>,
    adresse_client: Option<Extension<SocketAddr>>,
    requete: Request,
) -> Response {
    let chemin_uri = requete.uri().path().to_owned();
    let host_meta = chemin_uri == "/.well-known/host-meta";
    if requete.uri().to_string().len() > contexte.limites.longueur_uri_max {
        return erreur_http(
            ErreurNord::Limite {
                limite: "longueur-uri".to_owned(),
                maximum: contexte.limites.longueur_uri_max as u64,
            },
            414,
        );
    }
    let taille_entetes = requete
        .headers()
        .iter()
        .fold(0usize, |somme, (nom, valeur)| {
            somme
                .saturating_add(nom.as_str().len())
                .saturating_add(valeur.as_bytes().len())
        });
    if taille_entetes > contexte.limites.taille_entetes_max {
        return erreur_http(
            ErreurNord::Limite {
                limite: "taille-entetes".to_owned(),
                maximum: contexte.limites.taille_entetes_max as u64,
            },
            431,
        );
    }

    // La ressource publique ne dépend ni de l'identité ni du corps. Répondre ici empêche un
    // client anonyme de retenir un permis HTTPS pendant la lecture d'un corps lent ou volumineux.
    if host_meta {
        if matches!(
            requete.method(),
            &axum::http::Method::GET | &axum::http::Method::HEAD
        ) {
            return reponse_decouverte_publique(
                requete.uri(),
                requete.method() == axum::http::Method::HEAD,
            );
        }
        let mut reponse = StatusCode::METHOD_NOT_ALLOWED.into_response();
        reponse
            .headers_mut()
            .insert("allow", HeaderValue::from_static("GET, HEAD, OPTIONS"));
        return reponse;
    }

    let identite = if host_meta {
        None
    } else if let Some(Extension(identite)) = identite_certificat {
        Some(identite)
    } else {
        let Some((nom, mot_de_passe)) = requete
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(decoder_basic)
        else {
            return non_authentifie();
        };
        let auth = contexte.authentificateur.clone();
        let client = adresse_client.map_or(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            |Extension(v)| v.ip(),
        );
        match tokio::task::spawn_blocking(move || {
            auth.verifier_mot_de_passe(&nom, &mot_de_passe, client, Porte::Restconf)
        })
        .await
        {
            Ok(Ok(id)) => Some(id),
            _ => return non_authentifie(),
        }
    };

    let (parties, corps) = requete.into_parts();
    let maximum = contexte.limites.taille_message_max;
    let corps = match tokio::time::timeout(
        contexte.limites.delai_lecture_corps,
        to_bytes(corps, maximum),
    )
    .await
    {
        Ok(Ok(octets)) => octets,
        Ok(Err(_)) => {
            return erreur_http(
                ErreurNord::Limite {
                    limite: "taille-message".into(),
                    maximum: maximum as u64,
                },
                413,
            );
        }
        Err(_) => {
            return erreur_http(
                ErreurNord::Limite {
                    limite: "delai-corps".into(),
                    maximum: maximum as u64,
                },
                408,
            );
        }
    };
    let Some(identite) = identite else {
        return reponse_decouverte_publique(&parties.uri, false);
    };
    let Some(methode) = requete::MethodeHttp::depuis_texte(parties.method.as_str()) else {
        let mut reponse = erreur_http(
            ErreurNord::Usage {
                message: "méthode HTTP non prise en charge".into(),
            },
            405,
        );
        let autorise = if chemin_uri == "/restconf/operations"
            || chemin_uri.starts_with("/restconf/operations/")
        {
            "POST, OPTIONS"
        } else if chemin_uri == "/restconf/data" || chemin_uri.starts_with("/restconf/data/") {
            "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
        } else {
            "GET, HEAD, OPTIONS"
        };
        if let Ok(value) = HeaderValue::from_str(autorise) {
            reponse.headers_mut().insert("allow", value);
        }
        return reponse;
    };
    let en_tetes = parties
        .headers
        .iter()
        .filter_map(|(nom, valeur)| {
            valeur
                .to_str()
                .ok()
                .map(|v| (nom.as_str().to_owned(), v.to_owned()))
        })
        .collect();
    let chemin = parties.uri.path();
    let uri = if chemin == "/restconf/data/ietf-restconf-monitoring:restconf-state" {
        "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities".to_owned()
    } else {
        parties.uri.to_string()
    };
    let req = donnees::RequeteRestconf {
        methode,
        uri,
        en_tetes,
        corps: corps.to_vec(),
        identite,
    };
    let reponse = if est_chemin_decouverte(chemin) {
        decouverte::traiter(&contexte, &req).await
    } else if chemin == "/restconf/data" || chemin.starts_with("/restconf/data/") {
        donnees::traiter(&contexte, &req).await
    } else if chemin == "/restconf/operations" || chemin.starts_with("/restconf/operations/") {
        operations::traiter(&contexte, &req).await
    } else {
        let mut r = donnees::reponse_erreur(
            &ErreurNord::Usage {
                message: "chemin RESTCONF inconnu".into(),
            },
            SituationHttp::Generale,
            donnees::FormatCorps::Json,
        );
        r.statut = 404;
        r
    };
    vers_http(reponse)
}

fn est_chemin_decouverte(chemin: &str) -> bool {
    matches!(
        chemin,
        "/restconf"
            | "/restconf/"
            | "/restconf/yang-library-version"
            | "/restconf/data/ietf-yang-library:yang-library"
            | "/restconf/data/ietf-yang-library:modules-state"
            | "/restconf/data/ietf-restconf-monitoring:restconf-state"
            | "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities"
    ) || chemin.starts_with("/restconf/yang/")
}

fn reponse_decouverte_publique(uri: &axum::http::Uri, head: bool) -> Response {
    if uri.path() == "/.well-known/host-meta" {
        let body = decouverte::host_meta();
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

fn vers_http(reponse: donnees::ReponseRestconf) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(reponse.statut).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    for (nom, valeur) in reponse.en_tetes {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(nom.as_bytes()),
            HeaderValue::from_str(&valeur),
        ) {
            builder = builder.header(n, v);
        }
    }
    builder
        .body(Body::from(reponse.corps))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn erreur_http(erreur: ErreurNord, statut: u16) -> Response {
    let mut r =
        donnees::reponse_erreur(&erreur, SituationHttp::Generale, donnees::FormatCorps::Json);
    r.statut = statut;
    vers_http(r)
}

fn non_authentifie() -> Response {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", "Basic realm=\"RESTCONF\"")
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response())
}

fn decoder_basic(entete: &str) -> Option<(String, String)> {
    let (schema, encoded) = entete.split_once(' ')?;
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
pub struct ServeurHttps {
    adresse: SocketAddr,
    arret: tokio::sync::oneshot::Sender<()>,
    tache: tokio::task::JoinHandle<()>,
}
impl ServeurHttps {
    /// Adresse réellement écoutée.
    pub fn adresse_locale(&self) -> SocketAddr {
        self.adresse
    }
    /// Arrête l'écoute et termine les connexions en cours.
    pub async fn arreter(self) {
        let _ = self.arret.send(());
        let _ = tokio::time::timeout(Duration::from_secs(10), self.tache).await;
    }
}

/// Démarre le serveur HTTPS avec TLS obligatoire.
pub async fn demarrer_https(
    adresse: SocketAddr,
    tls_config: &ConfigTls,
    contexte: Arc<ContextePortes>,
) -> Result<ServeurHttps, ErreurNord> {
    let tls = tls::config_serveur(tls_config).map_err(|e| ErreurNord::Tls {
        raison: format!("restconf : {e}"),
    })?;
    let listener = tokio::net::TcpListener::bind(adresse)
        .await
        .map_err(|e| ErreurNord::Tls {
            raison: format!("restconf : impossible d'écouter sur {adresse} : {e}"),
        })?;
    let adresse = listener.local_addr().map_err(|e| ErreurNord::Tls {
        raison: format!("restconf : adresse d'écoute indisponible : {e}"),
    })?;
    let app = routeur(contexte.clone());
    let connexions_max = Arc::new(tokio::sync::Semaphore::new(
        contexte.limites.connexions_https_max,
    ));
    let limites = contexte.limites.clone();
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let tache = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        let mut connexions = tokio::task::JoinSet::new();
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
                    let Ok(permit) = connexions_max.clone().try_acquire_owned() else { continue };
                    let acceptor = acceptor.clone();
                    let app = app.clone();
                    let contexte = contexte.clone();
                    let limites = limites.clone();
                    connexions.spawn(async move {
                        let _permit = permit;
                        if let Ok(Ok(stream)) = tokio::time::timeout(limites.delai_poignee_main, acceptor.accept(socket)).await {
                                let adresse_client = Extension(peer);
                                let identite_certificat = stream.get_ref().1.peer_certificates().and_then(|certificats| certificats.first()).cloned();
                                let identite = if let Some(certificat) = identite_certificat {
                                    let auth = contexte.authentificateur.clone();
                                    let adresse = peer.ip();
                                    tokio::task::spawn_blocking(move || auth.identite_depuis_certificat(certificat.as_ref(), adresse, Porte::Restconf)).await.ok().and_then(Result::ok)
                                } else { None };
                                let service_router = app.layer(Extension(adresse_client));
                                let service_router = if let Some(identite) = identite { service_router.layer(Extension(identite)) } else { service_router };
                                let service = hyper_util::service::TowerToHyperService::new(service_router);
                                if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                                    use tokio::io::AsyncReadExt;
                                    const PREFACE_H2: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                                    let mut stream = stream;
                                    let mut prefixe = [0u8; 24];
                                    let preambule = tokio::time::timeout(
                                        limites.delai_lecture_entetes,
                                        stream.read_exact(&mut prefixe),
                                    ).await;
                                    if !matches!(preambule, Ok(Ok(_))) || &prefixe != PREFACE_H2 {
                                        return;
                                    }
                                    let io = hyper_util::rt::TokioIo::new(FluxAvecPrefixe::nouveau(stream, prefixe.to_vec()));
                                    let mut constructeur = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                                    constructeur.http2()
                                        .keep_alive_interval(Some(limites.delai_lecture_entetes))
                                        .keep_alive_timeout(limites.delai_lecture_entetes);
                                    let _ = constructeur.serve_connection_with_upgrades(io, service).await;
                                } else {
                                    let io = hyper_util::rt::TokioIo::new(stream);
                                    let mut constructeur = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                                    constructeur.http1().timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(limites.delai_lecture_entetes);
                                    let _ = constructeur.serve_connection_with_upgrades(io, service).await;
                                }
                        }
                    });
                }
                Some(_) = connexions.join_next(), if !connexions.is_empty() => {}
            }
        }
        connexions.abort_all();
        while connexions.join_next().await.is_some() {}
    });
    Ok(ServeurHttps {
        adresse,
        arret: tx,
        tache,
    })
}

/// Configuration des trois portes d'entrée.
#[derive(Debug, Clone)]
pub struct ConfigPortes {
    /// Adresse HTTPS.
    pub adresse_https: SocketAddr,
    /// Configuration TLS.
    pub tls: ConfigTls,
    /// NETCONF SSH.
    pub netconf: ConfigSsh,
    /// CLI SSH.
    pub cli: ConfigSsh,
}

/// Ensemble des trois serveurs en cours d'exécution.
#[derive(Debug)]
pub struct Portes {
    https: ServeurHttps,
    netconf: crate::netconf_serveur::session::ServeurSsh,
    cli: crate::netconf_serveur::session::ServeurSsh,
}
impl Portes {
    /// Adresse HTTPS effectivement écoutée.
    pub fn adresse_https(&self) -> SocketAddr {
        self.https.adresse_locale()
    }
    /// Adresse NETCONF effectivement écoutée.
    pub fn adresse_netconf(&self) -> SocketAddr {
        self.netconf.adresse_locale()
    }
    /// Adresse CLI effectivement écoutée.
    pub fn adresse_cli(&self) -> SocketAddr {
        self.cli.adresse_locale()
    }
    /// Arrête les trois portes.
    pub async fn arreter(self) {
        self.cli.arreter().await;
        self.netconf.arreter().await;
        self.https.arreter().await;
    }
}

/// Démarre HTTPS, NETCONF puis CLI, et nettoie les portes déjà ouvertes si un démarrage échoue.
pub async fn demarrer_portes(
    config: &ConfigPortes,
    contexte: Arc<ContextePortes>,
) -> Result<Portes, ErreurNord> {
    let https = demarrer_https(config.adresse_https, &config.tls, contexte.clone()).await?;
    let netconf = match crate::netconf_serveur::demarrer(&config.netconf, contexte.clone()).await {
        Ok(s) => s,
        Err(e) => {
            https.arreter().await;
            return Err(e);
        }
    };
    let cli = match crate::cli_interactive::demarrer(&config.cli, contexte).await {
        Ok(s) => s,
        Err(e) => {
            netconf.arreter().await;
            https.arreter().await;
            return Err(e);
        }
    };
    Ok(Portes {
        https,
        netconf,
        cli,
    })
}

#[cfg(test)]
mod tests {
    use super::{decoder_basic, est_chemin_decouverte};

    #[test]
    fn decode_basic_valide_et_refuse_entree_hors_limite() {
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
    fn les_routes_de_decouverte_sont_des_chemins_exacts() {
        assert!(est_chemin_decouverte(
            "/restconf/data/ietf-yang-library:yang-library"
        ));
        assert!(est_chemin_decouverte(
            "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities"
        ));
        assert!(est_chemin_decouverte(
            "/restconf/yang/ietf-interfaces@2018-02-20.yang"
        ));
        assert!(!est_chemin_decouverte(
            "/restconf/data/example:interface=restconf-state"
        ));
        assert!(!est_chemin_decouverte(
            "/restconf/data/example:yang-library"
        ));
    }
}
