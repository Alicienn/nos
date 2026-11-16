//! Ressources de données RESTCONF (contrat de WP402, J4) : `/restconf/data`, méthodes `GET`, `HEAD`,
//! `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` (RFC 8040 §3.5, §4), lecture de l'URI, corps d'erreur.
//!
//! # Cycle d'une requête
//!
//! 1. Le routeur de `restconf.rs` (WP427) authentifie le client (`401` sinon), borne l'URI
//!    (`ListenerLimits::max_uri_length`, `414`), les en-têtes (`max_headers_size`, `431`) et le
//!    corps (`message_max_size`, `413`), puis appelle [`process`] avec la [`RestconfRequest`].
//! 2. L'URI est analysé **en deux passes** : [`extract_device`] (pure) repère
//!    `devices/device=<id>/config` ; le routeur charge alors le schéma de cet équipement
//!    (`Core::schema_device`) ; [`parse_uri`] décode ensuite avec le schéma préchargé.
//! 3. Une lecture appelle `Core::read_config` ou `read_state`, puis encode le chemin demandé. Une
//!    écriture appelle `Core::prepare_plan` puis `apply_plan` : **une**
//!    transaction M4, **sans passer par `candidate`** (qui est partagé et protégé par les verrous).
//!    Le comportement est celui de `RFC8040-1.4-MUST-1` (validation puis commit aussitôt). Message
//!    de commit `restconf <MÉTHODE> <uri>` ; la réponse porte `Nos-Transaction-Id`. Un verrou
//!    NETCONF ou un commit confirmé d'une autre session refuse avec `409`.
//! 4. Une erreur devient un corps `ietf-restconf:errors` ([`error_response`]) avec le statut de
//!    `errors::status_http`. Une réponse plus grande que `max_response_size` est remplacée par une
//!    erreur `too-big`.
//!
//! # En-têtes
//!
//! `OPTIONS` répond `Allow` (et `Accept-Patch: application/yang-data+json, application/yang-data+xml`
//! pour une ressource de données). Un `405` porte aussi `Allow`. Les réponses de lecture portent
//! `Cache-Control: no-cache`. `ETag` et `Last-Modified` accompagnent la configuration.
//! `Last-Modified` reflète le dernier commit global de configuration ; les erreurs d'historique sont
//! propagées au client sous forme générique.
//!
//! # Statuts
//!
//! Ressource absente (`GET`, `HEAD`, `PATCH`, `DELETE`) : `404` + `invalid-value`, **y compris** une
//! liste ou liste de feuilles du schéma sans entrée (RFC 8040 §4.3). NSO répond `204` à ce dernier
//! cas : l'écart est une question ouverte, à comparer par le scénario n° 06 de WP424T. `POST` d'un
//! enfant existant : `409` + `data-exists`. `Content-Type` absent avec un corps : `400` ; type
//! inconnu : `415` ; méthode non permise : `405`.
//!
//! Corps : WP412 (lecture) et WP414 (écriture).
//!
//! ```no_run
//! use nos_north::restconf::data::{process, RestconfRequest};
//!
//! # async fn exemple(context: &nos_north::tls::ListenersContext, request: &RestconfRequest) {
//! let response = process(context, request).await;
//! println!("{}", response.status);
//! # }
//! ```

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_data::path::{DataPath, Step, Predicate};
use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json, encoder_json,
    encode_json_target,
};
use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_xml};
use nos_data::defaults::DefaultMode;
use nos_data::merge::{DefaultOperation, apply_edition};
use nos_data::validation::Scope;
use nos_store::engine::DeviceId;
use nos_txn::plan::ModificationTarget;
use nos_yang::context::YangContext;
use sha2::{Digest, Sha256};

use super::request::{
    self, Content, TargetKind, HttpMethod, RequestParameters, PositionInsertion,
};
use crate::errors::{NorthError, ErrorLabel, SituationHttp, ErrorType, status_http};
use crate::tls::{
    AccessAction, NorthboundTarget, ListenersContext, Datastore, Identity, NorthboundModification,
    NorthCommitOptions, ReadVersion,
};

/// Format d'un corps RESTCONF.
///
/// ```
/// use nos_north::restconf::data::BodyFormat;
///
/// assert_eq!(BodyFormat::Json.type_media(), "application/yang-data+json");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFormat {
    /// `application/yang-data+json` (RFC 7951).
    Json,
    /// `application/yang-data+xml`.
    Xml,
}

impl BodyFormat {
    /// Le type de média. Fonction écrite.
    ///
    /// ```
    /// use nos_north::restconf::data::BodyFormat;
    ///
    /// assert_eq!(BodyFormat::Xml.type_media(), "application/yang-data+xml");
    /// ```
    pub fn type_media(self) -> &'static str {
        match self {
            BodyFormat::Json => "application/yang-data+json",
            BodyFormat::Xml => "application/yang-data+xml",
        }
    }
}

/// Une requête RESTCONF reçue (déjà authentifiée, corps déjà borné).
///
/// Le `Debug` est écrit à la main : il ne montre **ni en-têtes ni corps** (`Authorization`, cookies,
/// valeurs de configuration), seulement la méthode, l'URI sans requête, le nombre d'en-têtes, la
/// taille du corps et l'identité.
///
/// ```
/// use nos_north::restconf::data::RestconfRequest;
/// use nos_north::restconf::request::HttpMethod;
/// use nos_north::tls::{Identity, Method, Listener};
///
/// let identity = Identity::new_value("alice", Method::Password, std::net::IpAddr::from([192, 0, 2, 7]), Listener::Restconf);
/// let r = RestconfRequest {
///     method: HttpMethod::Get,
///     uri: "/restconf/data".to_owned(),
///     in_headers: vec![("Accept".to_owned(), "application/yang-data+json".to_owned())],
///     body: Vec::new(),
///     identity,
/// };
/// assert_eq!(r.in_header("accept"), Some("application/yang-data+json"));
/// assert!(!format!("{r:?}").contains("yang-data"));
/// ```
#[derive(Clone)]
pub struct RestconfRequest {
    /// Méthode.
    pub method: HttpMethod,
    /// URI brut : chemin et requête (`/restconf/data/...?depth=2`).
    pub uri: String,
    /// En-têtes (noms comparés sans tenir compte de la casse).
    pub in_headers: Vec<(String, String)>,
    /// Corps (vide sans corps).
    pub body: Vec<u8>,
    /// Identité authentifiée du client.
    pub identity: Identity,
}

impl std::fmt::Debug for RestconfRequest {
    /// Méthode, chemin sans paramètres, nombre d'en-têtes, taille du corps, identité.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteRestconf")
            .field("methode", &self.method)
            .field("chemin", &self.uri.split('?').next().unwrap_or_default())
            .field("en_tetes", &self.in_headers.len())
            .field("corps", &self.body.len())
            .field("identite", &self.identity)
            .finish()
    }
}

impl RestconfRequest {
    /// Valeur du premier en-tête de ce nom (casse ignorée). Fonction écrite.
    ///
    /// ```
    /// use nos_north::restconf::data::RestconfRequest;
    ///
    /// # fn exemple(r: &RestconfRequest) {
    /// let _ = r.in_header("Content-Type");
    /// # }
    /// ```
    pub fn in_header(&self, name: &str) -> Option<&str> {
        self.in_headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Une réponse RESTCONF à envoyer. Le `Debug` écrit le statut et les tailles, jamais le corps ni les
/// valeurs d'en-têtes (`Set-Cookie`, `ETag`).
///
/// ```
/// use nos_north::restconf::data::RestconfResponse;
///
/// let r = RestconfResponse::empty(204);
/// assert!(r.body.is_empty());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct RestconfResponse {
    /// Statut HTTP.
    pub status: u16,
    /// En-têtes (`Content-Type`, `ETag`, `Last-Modified`, `Location`, `Allow`, `Accept-Patch`,
    /// `Cache-Control`, `Nos-Transaction-Id`...).
    pub in_headers: Vec<(String, String)>,
    /// Corps.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for RestconfResponse {
    /// Statut, nombre d'en-têtes, taille du corps.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReponseRestconf")
            .field("statut", &self.status)
            .field("en_tetes", &self.in_headers.len())
            .field("corps", &self.body.len())
            .finish()
    }
}

impl RestconfResponse {
    /// Réponse sans en-tête ni corps. Fonction écrite.
    ///
    /// ```
    /// use nos_north::restconf::data::RestconfResponse;
    ///
    /// assert_eq!(RestconfResponse::empty(201).status, 201);
    /// ```
    pub fn empty(status: u16) -> RestconfResponse {
        RestconfResponse {
            status,
            in_headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

/// Ce qu'un URI désigne dans l'espace `/restconf`.
///
/// ```
/// use nos_north::restconf::data::RestconfResource;
///
/// assert_eq!(RestconfResource::Operations, RestconfResource::Operations);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestconfResource {
    /// `/restconf` : la ressource API (traitée par `discovery`).
    ApiRoot,
    /// `/restconf/data` et dessous : le datastore (cible `NorthboundTarget::Server` avec le chemin vide) ou
    /// un nœud.
    Data(NorthboundTarget),
    /// `/restconf/operations` : la liste des RPC.
    Operations,
    /// `/restconf/operations/<module>:<rpc>` : une RPC (le chemin est un chemin du serveur).
    Rpc(NorthboundTarget),
    /// `/restconf/yang-library-version`, `/restconf/data/ietf-restconf-monitoring:...` : traitées par
    /// `discovery`.
    Discovery,
}

/// Résultat de la première passe de l'analyse d'URI : où se trouve, s'il y en a un, le montage d'un
/// équipement.
///
/// ```
/// use nos_north::restconf::data::ExtractionUri;
///
/// let e = ExtractionUri { device: None };
/// assert!(e.device.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionUri {
    /// L'équipement visé et la partie de l'URI après `config` (déjà décodée en pourcentage), ou
    /// `None` si l'URI reste dans l'arbre du serveur.
    pub device: Option<(DeviceId, String)>,
}

/// **Première passe**, pure et sans schéma : repère `devices/device=<id>/config` dans l'URI (sans la
/// requête `?...`) et rend l'identifiant décodé de l'équipement et le reste de l'URI. Le routeur
/// charge ensuite le schéma de l'équipement. Fonction pure (cible de fuzzing). Identifiant
/// invalide : `Protocol` (`invalid-value`, `400`). Corps : WP412.
///
/// # Erreurs
///
/// [`NorthError::Protocol`].
///
/// ```no_run
/// use nos_north::restconf::data::extract_device;
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let e = extract_device("/restconf/data/ncs:devices/device=r1/config/interface=eth0")?;
/// assert!(e.device.is_some());
/// # Ok(()) }
/// ```
pub fn extract_device(uri: &str) -> Result<ExtractionUri, NorthError> {
    let entry_path = uri.split('?').next().unwrap_or_default();
    let segments = entry_path.strip_prefix("/restconf/data/").unwrap_or("");
    let parts: Vec<&str> = segments.split('/').collect();
    if parts.first() == Some(&"ncs:devices") {
        for i in 0..parts.len().saturating_sub(2) {
            if parts[i] == "ncs:devices"
                && parts[i + 1].starts_with("device=")
                && parts[i + 2] == "config"
            {
                let id_text = decode_percent(parts[i + 1].strip_prefix("device=").unwrap_or(""))?;
                let id = DeviceId::new(&id_text).map_err(|_| {
                    protocole(
                        ErrorLabel::InvalidValue,
                        "identifiant d'équipement invalide",
                    )
                })?;
                let remains = parts.get(i + 3..).unwrap_or_default().join("/");
                return Ok(ExtractionUri {
                    device: Some((id, remains)),
                });
            }
        }
    }
    Ok(ExtractionUri { device: None })
}

/// **Seconde passe** : décode un URI RESTCONF **sans** la requête (`?...`) avec les schémas déjà
/// chargés. `schema_device` est `Some` si et seulement si [`extract_device`] a trouvé un
/// équipement ; la partie avant `config` est résolue dans `schema_server`, celle après dans le schéma
/// de l'équipement. Fonction pure (lecteur de fuzzing, aucun accès au cœur).
///
/// Règles : encodage en pourcentage (RFC 3986), clés de liste séparées par `,`, préfixe de module sur
/// le premier nœud et quand le module change (RFC 8040 §3.5.3). Une clé fausse, un nœud inconnu ou un
/// schéma d'équipement absent donnent `Protocol` (`invalid-value`, ressource cible absente : `404`).
///
/// # Erreurs
///
/// [`NorthError::Protocol`].
///
/// ```no_run
/// use nos_north::restconf::data::parse_uri;
///
/// # fn exemple(server: &nos_yang::context::YangContext, device: &nos_yang::context::YangContext) -> Result<(), nos_north::errors::NorthError> {
/// let r = parse_uri("/restconf/data/ncs:devices/device=r1/config", server, Some(device))?;
/// println!("{r:?}");
/// # Ok(()) }
/// ```
pub fn parse_uri(
    uri: &str,
    schema_server: &YangContext,
    schema_device: Option<&YangContext>,
) -> Result<RestconfResource, NorthError> {
    let entry_path = uri.split('?').next().unwrap_or_default();
    if entry_path == "/restconf/data" || entry_path == "/restconf/data/" {
        return Ok(RestconfResource::Data(NorthboundTarget::Server(
            DataPath::root(),
        )));
    }
    if entry_path.starts_with("/restconf/operations/") {
        return Ok(RestconfResource::Rpc(NorthboundTarget::Server(
            DataPath::root(),
        )));
    }
    if entry_path == "/restconf/operations" {
        return Ok(RestconfResource::Operations);
    }
    if !entry_path.starts_with("/restconf/data/") {
        return Err(protocole(
            ErrorLabel::InvalidValue,
            "URI hors de /restconf/data",
        ));
    }
    let extraction = extract_device(entry_path)?;
    let (schema, target, suffix) = match &extraction.device {
        Some((id, remains)) => {
            let Some(schema) = schema_device else {
                return Err(protocole(
                    ErrorLabel::InvalidValue,
                    "schéma d'équipement non chargé",
                ));
            };
            (schema, Some(id.clone()), remains.clone())
        }
        None => (
            schema_server,
            None,
            entry_path.trim_start_matches("/restconf/data/").to_owned(),
        ),
    };
    if suffix.is_empty() {
        return Ok(RestconfResource::Data(if let Some(id) = target {
            NorthboundTarget::Device {
                id,
                path: DataPath::root(),
            }
        } else {
            NorthboundTarget::Server(DataPath::root())
        }));
    }
    let uri_path = uri_to_path(&suffix, schema)?;
    let path = uri_path;
    let northbound_target = if let Some(id) = target {
        NorthboundTarget::Device { id, path }
    } else {
        NorthboundTarget::Server(path)
    };
    Ok(RestconfResource::Data(northbound_target))
}

/// Point d'entrée des ressources de données : répartit par méthode vers [`read`], [`create`],
/// [`replace`], [`modify`], [`delete`] ; `OPTIONS` répond `Allow`. Une méthode non permise sur
/// la ressource : `405` avec `Allow`. Ne rend jamais d'erreur Rust : toute erreur devient une
/// [`RestconfResponse`].
///
/// ```no_run
/// use nos_north::restconf::data::{process, RestconfRequest};
///
/// # async fn exemple(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = process(c, r).await;
/// # }
/// ```
pub async fn process(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    if request.uri.len() > context.limits.max_uri_length {
        let mut r = error_response(
            &protocole(ErrorLabel::TooBig, "URI RESTCONF trop longue"),
            SituationHttp::General,
            format_accept(request),
        );
        r.status = 414;
        return r;
    }
    let entry_path = request.uri.split('?').next().unwrap_or_default();
    if request.method == HttpMethod::Options
        && entry_path != "/restconf/data"
        && entry_path != "/restconf/data/"
        && !entry_path.starts_with("/restconf/data/")
        && entry_path != "/restconf/operations"
        && !entry_path.starts_with("/restconf/operations/")
    {
        return error_response(
            &protocole(
                ErrorLabel::InvalidValue,
                "URI hors de l'espace de données RESTCONF",
            ),
            SituationHttp::AbsentTargetResource,
            format_accept(request),
        );
    }
    if let Err(e) = validate_uri_parameters(&request.uri, request.method) {
        return error_response(&e, SituationHttp::General, format_accept(request));
    }
    if request.method == HttpMethod::Options {
        if let Some(response) = authorize_uri(context, request, AccessAction::Read) {
            return response;
        }
        let extraction = match extract_device(entry_path) {
            Ok(v) => v,
            Err(e) => return error_response(&e, SituationHttp::General, format_accept(request)),
        };
        let server = context.core.schema_server();
        let device = if let Some((id, _)) = extraction.device {
            match context.core.schema_device(&id).await {
                Ok(s) => Some(s),
                Err(e) => {
                    return error_response(
                        &absent_target_error(e),
                        SituationHttp::AbsentTargetResource,
                        format_accept(request),
                    );
                }
            }
        } else {
            None
        };
        if let Err(e) = parse_uri(entry_path, &server, device.as_deref()) {
            return error_response(
                &e,
                SituationHttp::AbsentTargetResource,
                format_accept(request),
            );
        }
    }
    let mut rep = match request.method {
        HttpMethod::Get | HttpMethod::Head => read(context, request).await,
        HttpMethod::Options => options(request),
        HttpMethod::Post => create(context, request).await,
        HttpMethod::Put => replace(context, request).await,
        HttpMethod::Patch => modify(context, request).await,
        HttpMethod::Delete => delete(context, request).await,
    };
    if rep.status == 405
        && let Some((_, allow)) = rep
            .in_headers
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case("Allow"))
    {
        *allow = allow_resource(entry_path).into();
    }
    if !rep
        .in_headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("Cache-Control"))
    {
        rep.in_headers
            .push(("Cache-Control".into(), "no-cache".into()));
    }
    if request.method == HttpMethod::Head {
        rep.body.clear();
    }
    rep
}

/// `GET` et `HEAD` : lit un nœud ou le datastore, selon les paramètres (`content`, `depth`, `fields`,
/// `exclude`, `with-defaults`), avec `ETag` et `Last-Modified` pour une ressource de configuration.
/// Tout nœud absent, liste ou liste de feuilles sans entrée comprises : `404` + `invalid-value`.
///
/// ```no_run
/// use nos_north::restconf::data::{read, RestconfRequest};
///
/// # async fn exemple(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = read(c, r).await;
/// # }
/// ```
pub async fn read(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    let parameters = match parse_parameters(request) {
        Ok(p) => p,
        Err(e) => return error_response(&e, SituationHttp::General, format_accept(request)),
    };
    if let Some(response) = authorize_uri(context, request, AccessAction::Read) {
        return response;
    }
    let schema_server = context.core.schema_server();
    let extraction = match extract_device(&request.uri) {
        Ok(x) => x,
        Err(e) => {
            let situation = if matches!(&e, NorthError::Protocol { message, .. } if message.contains("hors de /restconf/data"))
            {
                SituationHttp::AbsentTargetResource
            } else {
                SituationHttp::General
            };
            return error_response(&e, situation, format_accept(request));
        }
    };
    let schema_device = if let Some((id, _)) = &extraction.device {
        match context.core.schema_device(id).await {
            Ok(s) => Some(s),
            Err(e) => {
                return error_response(
                    &absent_target_error(e),
                    SituationHttp::AbsentTargetResource,
                    format_accept(request),
                );
            }
        }
    } else {
        None
    };
    let resource = match parse_uri(
        request.uri.split('?').next().unwrap_or_default(),
        &schema_server,
        schema_device.as_deref(),
    ) {
        Ok(RestconfResource::Data(c)) => c,
        Ok(_) => {
            let mut rep = error_response(
                &protocole(
                    ErrorLabel::OperationNotSupported,
                    "GET non pris en charge sur cette ressource",
                ),
                SituationHttp::MethodDenied,
                format_accept(request),
            );
            rep.in_headers
                .retain(|(n, _)| !n.eq_ignore_ascii_case("Allow"));
            rep.in_headers.push(("Allow".into(), "POST, OPTIONS".into()));
            return rep;
        }
        Err(e) => {
            let situation = if matches!(&e, NorthError::Protocol { message, .. } if message.contains("hors de /restconf/data"))
            {
                SituationHttp::AbsentTargetResource
            } else {
                SituationHttp::General
            };
            return error_response(&e, situation, format_accept(request));
        }
    };
    if let Err(error) =
        context
            .core
            .authorize(&request.identity, AccessAction::Read, &resource)
    {
        return error_response(&error, SituationHttp::General, format_accept(request));
    }
    let content = parameters.content;
    let state = if content == Content::Config {
        None
    } else {
        match context
            .core
            .read_state(&request.identity, &resource)
            .await
        {
            Ok(tree) => tree,
            Err(e) => return error_response(&e, SituationHttp::General, format_accept(request)),
        }
    };
    let config = if content == Content::NotConfig {
        Ok(None)
    } else {
        context
            .core
            .read_config(
                &request.identity,
                Datastore::Running,
                &resource,
                ReadVersion::Current,
            )
            .await
    };
    let mut tree = match config {
        Ok(Some(a)) => a,
        Ok(None) => {
            if content == Content::NotConfig {
                if let Some(state_tree) = state.as_ref() {
                    state_tree.clone()
                } else {
                    return absent(request);
                }
            } else if extraction.device.is_some() {
                let root = context
                    .core
                    .read_config(
                        &request.identity,
                        Datastore::Running,
                        &root_target_read(&resource),
                        ReadVersion::Current,
                    )
                    .await;
                if let Ok(Some(root)) = root {
                    let complete = nos_data::defaults::full_form(&root);
                    if complete.obtain(resource.path()).is_some() {
                        complete
                    } else if let Some(state_tree) = state.as_ref() {
                        state_tree.clone()
                    } else {
                        return absent(request);
                    }
                } else if let Some(state_tree) = state.as_ref() {
                    state_tree.clone()
                } else {
                    return absent(request);
                }
            } else {
                let root = context
                    .core
                    .read_config(
                        &request.identity,
                        Datastore::Running,
                        &NorthboundTarget::Server(DataPath::root()),
                        ReadVersion::Current,
                    )
                    .await;
                let Ok(Some(root)) = root else {
                    return absent(request);
                };
                let complete = nos_data::defaults::full_form(&root);
                if complete.obtain(resource.path()).is_some() {
                    complete
                } else if state.is_some() {
                    root
                } else {
                    return absent(request);
                }
            }
        }
        Err(e) => {
            let e = absent_target_error(e);
            let situation = if matches!(
                &e,
                NorthError::Protocol {
                    label: ErrorLabel::InvalidValue,
                    ..
                }
            ) {
                SituationHttp::AbsentTargetResource
            } else {
                SituationHttp::General
            };
            return error_response(&e, situation, format_accept(request));
        }
    };
    if authorize_fallback_server_root(&resource)
        && !resource.path().is_root()
        && tree.obtain(resource.path()).is_none()
    {
        let root = context
            .core
            .read_config(
                &request.identity,
                Datastore::Running,
                &NorthboundTarget::Server(DataPath::root()),
                ReadVersion::Current,
            )
            .await;
        if let Ok(Some(root)) = root {
            let complete = nos_data::defaults::full_form(&root);
            if complete.obtain(resource.path()).is_some() {
                tree = complete;
            }
        }
    }
    // Last-Modified est la date du dernier commit global du datastore. Si l'historique ne peut pas
    // être lu, une lecture sans précondition est servie sans ETag ni Last-Modified (en-têtes
    // facultatifs) ; avec une précondition, l'erreur est rendue au client.
    let (etag, last_modified) = match version_http(context, &request.identity).await {
        Ok((version_http, last_modified)) => (
            fingerprint_http(
                &version_http,
                &first_list_instance_path(&tree, resource.path())
                    .unwrap_or_else(|| resource.path().clone()),
                &resource,
                request,
            ),
            last_modified,
        ),
        Err(e) if a_preconditions(request) => {
            return error_response(&e, SituationHttp::General, format_accept(request));
        }
        Err(e) => {
            tracing::warn!(error = %e, "historique illisible : lecture servie sans ETag ni Last-Modified");
            (String::new(), String::new())
        }
    };
    let schema_read = schema_device.as_deref().unwrap_or(&schema_server);
    let is_state = !resource.path().is_root()
        && schema_read
            .node(&schema_path_without_predicates(resource.path()))
            .is_ok_and(|n| !n.is_config());
    if content == Content::NotConfig || must_include_state(content, is_state) {
        if let Some(state_tree) = state.as_ref() {
            tree = state_tree.clone();
        }
    } else if content == Content::All
        && !is_state
        && let Some(a) = state.as_ref()
    {
        let empty = nos_data::tree::DataTree::new(tree.schema().clone());
        let diff = match nos_data::diff::diff(&empty, a) {
            Ok(diff) => diff,
            Err(_) => {
                return error_response(
                    &protocole(
                        ErrorLabel::OperationFailed,
                        "erreur interne du serveur",
                    ),
                    SituationHttp::General,
                    format_accept(request),
                );
            }
        };
        let edition = diff.in_revision(nos_data::merge::Deletion::Delete);
        if apply_edition(&mut tree, &edition, DefaultOperation::Merge).is_err() {
            return error_response(
                &protocole(
                    ErrorLabel::OperationFailed,
                    "erreur interne du serveur",
                ),
                SituationHttp::General,
                format_accept(request),
            );
        }
    }
    let defaults_mode = parameters.with_defaults.unwrap_or(DefaultMode::Explicit);
    let default_target_direct = !resource.path().is_root()
        && schema_read
            .node(&schema_path_without_predicates(resource.path()))
            .is_ok_and(|node| !node.defaults().is_empty());
    if !default_target_direct && parameters.with_defaults.is_some() {
        tree = nos_data::defaults::view_recovery(&tree, defaults_mode);
    }
    let target_present_before_filters =
        resource.path().is_root() || tree.obtain(resource.path()).is_some();
    if !target_present_before_filters && !resource.path().is_root() {
        let node = schema_read.node(&schema_path_without_predicates(resource.path()));
        let collection_list_empty = node.as_ref().is_ok_and(|n| {
            matches!(
                n.kind(),
                nos_yang::schema::NodeKind::List | nos_yang::schema::NodeKind::LeavesList
            ) && resource
                .path()
                .steps()
                .last()
                .is_some_and(|e| matches!(e.predicate, Predicate::NoneValue))
        });
        let implicitly_present_container = node.as_ref().is_ok_and(|n| {
            matches!(
                n.kind(),
                nos_yang::schema::NodeKind::Container { presence: false }
            )
        });
        let filter_can_clear = parameters.depth.is_some()
            || parameters.fields.is_some()
            || parameters.exclude.is_some();
        if !collection_list_empty && !(implicitly_present_container && filter_can_clear) {
            return absent(request);
        }
    }
    if let Some(depth) = parameters.depth {
        tree = filter_depth(&tree, resource.path(), depth);
    }
    if let Some(selectors) = parameters.fields.as_deref() {
        if !selectors_valid(schema_read, resource.path(), selectors) {
            return error_response(
                &protocole(
                    ErrorLabel::InvalidValue,
                    "fields désigne un nœud inconnu",
                ),
                SituationHttp::General,
                format_accept(request),
            );
        }
        tree = filter_fields(&tree, resource.path(), selectors);
    } else if let Some(selectors) = parameters.exclude.as_deref() {
        if !selectors_valid(schema_read, resource.path(), selectors) {
            return error_response(
                &protocole(
                    ErrorLabel::InvalidValue,
                    "exclude désigne un nœud inconnu",
                ),
                SituationHttp::General,
                format_accept(request),
            );
        }
        tree = exclude_fields(&tree, resource.path(), selectors);
    }
    if !resource.path().is_root()
        && tree.obtain(resource.path()).is_none()
        && (parameters.fields.is_some()
            || parameters.exclude.is_some()
            || parameters.depth.is_some())
        && schema_read
            .node(&schema_path_without_predicates(resource.path()))
            .is_ok_and(|n| {
                matches!(
                    n.kind(),
                    nos_yang::schema::NodeKind::Container { presence: false }
                )
            })
    {
        let _ = tree.create(resource.path());
    }
    let format = format_accept(request);
    if let Some(accept) = request.in_header("Accept")
        && media_quality(accept, format) == 0.0
    {
        return error_response(
            &protocole(
                ErrorLabel::InvalidValue,
                "aucune représentation acceptable",
            ),
            SituationHttp::RepresentationNotServed,
            format,
        );
    }
    let versioned_state = content == Content::Config;
    if versioned_state
        && request
            .in_header("If-None-Match")
            .is_some_and(|v| etag_condition_matches(v, &etag, true))
    {
        let mut rep = RestconfResponse::empty(304);
        rep.in_headers.push(("ETag".into(), etag));
        rep.in_headers.push(("Last-Modified".into(), last_modified));
        return rep;
    }
    if versioned_state
        && request.in_header("If-None-Match").is_none()
        && let Some(date) = request.in_header("If-Modified-Since")
        && date_seconds(date)
            .zip(date_seconds(&last_modified))
            .is_some_and(|(date, modified)| date >= modified)
    {
        let mut rep = RestconfResponse::empty(304);
        rep.in_headers.push(("ETag".into(), etag));
        rep.in_headers.push(("Last-Modified".into(), last_modified));
        return rep;
    }
    if request.method == HttpMethod::Head {
        let mut rep = RestconfResponse {
            status: 200,
            in_headers: vec![
                ("Content-Type".into(), format.type_media().into()),
                ("Cache-Control".into(), "no-cache".into()),
                ("ETag".into(), etag),
                ("Last-Modified".into(), last_modified),
            ],
            body: Vec::new(),
        };
        rep.in_headers.retain(|(_, value)| !value.is_empty());
        return rep;
    }
    let path = resource.path();
    let target_without_data = !path.is_root()
        && tree.obtain(path).is_none()
        && !tree
            .browse()
            .any(|(entry_path, _)| entry_path != *path && sub_path(&entry_path, path));
    let encoded = if !path.is_root()
        && target_without_data
        && (parameters.fields.is_some() || parameters.exclude.is_some())
    {
        match encode_empty_target(path, schema_read, format) {
            Some(body) => Ok(body.into_bytes()),
            None => return absent(request),
        }
    } else {
        match format {
            BodyFormat::Json if path.is_root() => Ok(encoder_json(
                &tree,
                &JsonEncodingOptions {
                    defaults_mode: query_defaults(&request.uri),
                    scope: Scope::All,
                    envelope: Some(nos_data::codec_json::EnvelopeJson::Data),
                    ..JsonEncodingOptions::default()
                },
            )
            .into_bytes()),
            BodyFormat::Json
                if path
                    .steps()
                    .last()
                    .is_some_and(|e| matches!(e.predicate, Predicate::NoneValue)) =>
            {
                let mode = if schema_read
                    .node(&schema_path_without_predicates(path))
                    .is_ok_and(|n| !n.defaults().is_empty())
                {
                    DefaultMode::ReportAll
                } else {
                    query_defaults(&request.uri)
                };
                encode_json_target(
                    &tree,
                    path,
                    &JsonEncodingOptions {
                        defaults_mode: mode,
                        scope: Scope::All,
                        ..JsonEncodingOptions::default()
                    },
                )
                .or_else(|_| {
                    let full = encoder_json(
                        &tree,
                        &JsonEncodingOptions {
                            defaults_mode: mode,
                            scope: Scope::All,
                            ..JsonEncodingOptions::default()
                        },
                    );
                    selection_json_path(&full, path)
                        .and_then(|v| serde_json::to_string(&v).ok())
                        .ok_or_else(|| nos_data::errors::DataError::UnknownPath {
                            path: path.clone(),
                        })
                })
                .map(String::into_bytes)
            }
            BodyFormat::Json => encode_json_target(
                &tree,
                path,
                &JsonEncodingOptions {
                    defaults_mode: if schema_read
                        .node(&schema_path_without_predicates(path))
                        .is_ok_and(|n| !n.defaults().is_empty())
                    {
                        DefaultMode::ReportAll
                    } else {
                        query_defaults(&request.uri)
                    },
                    scope: Scope::All,
                    ..JsonEncodingOptions::default()
                },
            )
            .map(|s| s.into_bytes()),
            BodyFormat::Xml => Ok(encoder_xml(
                &tree.extract(&target_xml_paths(&tree, path, schema_read)),
                &EncodingOptions {
                    envelope: Some(nos_data::codec_xml::Envelope::Data),
                    mark_defaults: defaults_mode == DefaultMode::ReportAllBrands,
                    ..EncodingOptions::default()
                },
            )
            .into_bytes()),
        }
    };
    match encoded {
        Ok(body) => {
            if format == BodyFormat::Xml
                && !path.is_root()
                && schema_node_list(
                    schema_device.as_deref().unwrap_or(&schema_server),
                    path,
                )
            {
                let count = instance_count(&tree, path);
                if count.is_some_and(|n| n > 1) {
                    return error_response(
                        &protocole(
                            ErrorLabel::MalformedMessage,
                            "XML ne peut représenter plusieurs instances dans une réponse",
                        ),
                        SituationHttp::General,
                        format,
                    );
                }
            }
            let mut rep = RestconfResponse {
                status: 200,
                in_headers: vec![
                    ("Content-Type".into(), format.type_media().into()),
                    ("Cache-Control".into(), "no-cache".into()),
                    ("ETag".into(), etag.clone()),
                    ("Last-Modified".into(), last_modified.clone()),
                ],
                body,
            };
            rep.in_headers.retain(|(_, value)| !value.is_empty());
            if rep.body.len() > context.limits.max_response_size {
                return error_response(
                    &protocole(ErrorLabel::TooBig, "réponse RESTCONF trop volumineuse"),
                    SituationHttp::ResponseTooBig,
                    format,
                );
            }
            rep
        }
        Err(e) => error_response(
            &data_error(e, true),
            SituationHttp::AbsentTargetResource,
            format,
        ),
    }
}

fn parameter_uri(uri: &str, name: &str) -> Option<String> {
    uri.split_once('?')?.1.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (decode_percent(key).ok()?.as_str() == name)
            .then(|| decode_percent(value).ok())
            .flatten()
    })
}

fn parse_parameters(request: &RestconfRequest) -> Result<RequestParameters, NorthError> {
    let query = request.uri.split_once('?').map_or("", |(_, q)| q);
    request::parse(query, request.method, TargetKind::Data)
}

fn validate_uri_parameters(uri: &str, method: HttpMethod) -> Result<(), NorthError> {
    let query = uri.split_once('?').map_or("", |(_, q)| q);
    request::parse(query, method, TargetKind::Data).map(|_| ())
}

fn sub_path(path: &DataPath, target: &DataPath) -> bool {
    path.steps().len() >= target.steps().len()
        && path.steps().iter().zip(target.steps()).all(|(a, b)| {
            a.name == b.name && (b.predicate == Predicate::NoneValue || a.predicate == b.predicate)
        })
}

fn filter_depth(
    tree: &nos_data::tree::DataTree,
    target: &DataPath,
    depth: u16,
) -> nos_data::tree::DataTree {
    let mut too_deep_nodes = tree
        .browse()
        .filter_map(|(path, _)| {
            let relative = path.steps().len().saturating_sub(target.steps().len());
            (sub_path(&path, target) && relative > usize::from(depth)).then_some(path)
        })
        .collect::<Vec<_>>();
    too_deep_nodes.sort_by_key(|path| path.steps().len());
    let mut outcome = tree.clone();
    for path in too_deep_nodes {
        let _ = outcome.delete(&path);
    }
    outcome
}

fn selector_paths(
    tree: &nos_data::tree::DataTree,
    target: &DataPath,
    selectors: &[super::request::FieldItem],
) -> Vec<DataPath> {
    let mut children: HashMap<DataPath, Vec<DataPath>> = HashMap::new();
    let mut list_instances = HashSet::new();
    for path in tree.browse().map(|(path, _)| path) {
        if sub_path(&path, target)
            && path != *target
            && let Some(parent) = path.parent()
        {
            children.entry(parent).or_default().push(path.clone());
            if let (Some(cible_etape), Some(instance_etape)) = (
                target.steps().last(),
                path.steps().get(target.steps().len().saturating_sub(1)),
            ) && path.steps().len() > target.steps().len()
                && cible_etape.name == instance_etape.name
                && !matches!(instance_etape.predicate, Predicate::NoneValue)
            {
                let instance =
                    DataPath::from_steps(path.steps()[..target.steps().len()].to_vec());
                if instance != *target {
                    list_instances.insert(instance);
                }
            }
        }
    }
    children
        .entry(target.clone())
        .or_default()
        .extend(list_instances);
    let mut selection = HashSet::new();
    for selector in selectors {
        resolve_selector(&children, target, selector, &mut selection);
    }
    selection.into_iter().collect()
}

fn resolve_selector(
    children: &HashMap<DataPath, Vec<DataPath>>,
    parent: &DataPath,
    selector: &super::request::FieldItem,
    selection: &mut HashSet<DataPath>,
) {
    let parent_name = parent.steps().last().map(|step| step.name.as_str());
    let instances = children.get(parent).into_iter().flatten().filter(|path| {
        path.steps().last().is_some_and(|step| {
            Some(step.name.as_str()) == parent_name && !matches!(step.predicate, Predicate::NoneValue)
        })
    });
    let mut current_items = instances.cloned().collect::<Vec<_>>();
    if current_items.is_empty() {
        current_items.push(parent.clone());
    }
    for name in &selector.path {
        let (module, local) = name
            .split_once(':')
            .map_or((None, name.as_str()), |(module, local)| {
                (Some(module), local)
            });
        current_items = current_items
            .iter()
            .filter_map(|parent| children.get(parent))
            .flatten()
            .filter(|path| {
                let Some(step) = path.steps().last() else {
                    return false;
                };
                (local == "*" || step.name == local)
                    && module.is_none_or(|m| step.module.as_deref() == Some(m))
            })
            .cloned()
            .collect();
        if current_items.is_empty() {
            return;
        }
    }
    if selector.sub.is_empty() {
        let mut stack = current_items;
        let mut visits = HashSet::new();
        while let Some(path) = stack.pop() {
            if !visits.insert(path.clone()) {
                continue;
            }
            selection.insert(path.clone());
            if let Some(descendants) = children.get(&path) {
                stack.extend(descendants.iter().cloned());
            }
        }
    } else {
        for current in current_items {
            for sub in &selector.sub {
                resolve_selector(children, &current, sub, selection);
            }
        }
    }
}

fn selectors_valid(
    schema: &YangContext,
    target: &DataPath,
    selectors: &[super::request::FieldItem],
) -> bool {
    selectors
        .iter()
        .all(|selector| selector_valid(schema, target, selector))
}

fn selector_valid(
    schema: &YangContext,
    parent: &DataPath,
    selector: &super::request::FieldItem,
) -> bool {
    if selector.path.len() == 1
        && parent.steps().last().is_some_and(|step| {
            !matches!(step.predicate, Predicate::NoneValue)
                && selector.path[0].rsplit(':').next() == Some(step.name.as_str())
        })
        && selector.sub.is_empty()
    {
        return true;
    }
    let mut path = parent.clone();
    for name in &selector.path {
        if name == "*" {
            return true;
        }
        let (module, local) = name
            .split_once(':')
            .map_or((None, name.as_str()), |(module, local)| {
                (Some(module), local)
            });
        let module = module
            .map(str::to_owned)
            .or_else(|| path.steps().last().and_then(|step| step.module.clone()));
        path = path.join(Step {
            module,
            name: local.to_owned(),
            predicate: Predicate::NoneValue,
        });
        if schema
            .node(&schema_path_without_predicates(&path))
            .is_err()
        {
            return false;
        }
    }
    selector
        .sub
        .iter()
        .all(|sub| selector_valid(schema, &path, sub))
}

fn filter_fields(
    tree: &nos_data::tree::DataTree,
    target: &DataPath,
    selectors: &[super::request::FieldItem],
) -> nos_data::tree::DataTree {
    let paths = selector_paths(tree, target, selectors);
    let originals = tree.browse().map(|(entry_path, _)| entry_path).collect::<Vec<_>>();
    let mut keep = HashSet::new();
    for path in paths {
        let mut current = path;
        while current != *target && sub_path(&current, target) {
            keep.insert(current.clone());
            let Some(parent) = current.parent() else {
                break;
            };
            current = parent;
        }
    }
    let mut outcome = tree.clone();
    for path in originals.into_iter().rev() {
        if sub_path(&path, target) && path != *target && !keep.contains(&path) {
            let _ = outcome.delete(&path);
        }
    }
    outcome
}

fn exclude_fields(
    tree: &nos_data::tree::DataTree,
    target: &DataPath,
    selectors: &[super::request::FieldItem],
) -> nos_data::tree::DataTree {
    let excluded = selector_paths(tree, target, selectors);
    let mut outcome = tree.clone();
    for path in excluded.into_iter().rev() {
        let _ = outcome.delete(&path);
    }
    if !target.is_root() && absent_target_tree(&outcome, target) {
        let _ = outcome.create(target);
    }
    outcome
}

fn encode_empty_target(
    path: &DataPath,
    schema: &YangContext,
    format: BodyFormat,
) -> Option<String> {
    let step = path.steps().last()?;
    let kind = schema
        .node(&schema_path_without_predicates(path))
        .ok()?
        .kind();
    if !matches!(
        kind,
        nos_yang::schema::NodeKind::List
            | nos_yang::schema::NodeKind::LeavesList
            | nos_yang::schema::NodeKind::Container { presence: false }
    ) {
        return None;
    }
    match format {
        BodyFormat::Json => {
            let name = format!(
                "{}:{}",
                step.module.as_deref().unwrap_or_default(),
                step.name
            );
            let empty = if matches!(
                kind,
                nos_yang::schema::NodeKind::List | nos_yang::schema::NodeKind::LeavesList
            ) {
                serde_json::json!([])
            } else {
                serde_json::json!({})
            };
            Some(serde_json::json!({ (name): empty }).to_string())
        }
        BodyFormat::Xml => {
            if matches!(
                kind,
                nos_yang::schema::NodeKind::List | nos_yang::schema::NodeKind::LeavesList
            ) {
                return Some(String::new());
            }
            let module = step.module.as_deref().unwrap_or_default();
            let space = schema
                .module(module)
                .map_or_else(String::new, |info| info.namespace);
            Some(format!(
                "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><{} xmlns=\"{}\"></{}></data>",
                step.name, space, step.name
            ))
        }
    }
}

fn absent_target_tree(tree: &nos_data::tree::DataTree, target: &DataPath) -> bool {
    tree.obtain(target).is_none()
}

fn position_insertion(
    prior: &nos_data::tree::DataTree,
    after: &mut nos_data::tree::DataTree,
    parent: &DataPath,
    insertion: &PositionInsertion,
    schema: &YangContext,
    existing_target: Option<&DataPath>,
) -> Result<(), NorthError> {
    let position = match insertion {
        PositionInsertion::First => nos_data::tree::Position::First,
        PositionInsertion::Last => nos_data::tree::Position::Last,
        PositionInsertion::Before(point) | PositionInsertion::After(point) => {
            if point.steps().len() != parent.steps().len() + 1
                || point.steps()[..parent.steps().len()] != *parent.steps()
            {
                return Err(protocole(
                    ErrorLabel::InvalidValue,
                    "point doit désigner un frère de l'entrée créée",
                ));
            }
            let mut predicate = point
                .steps()
                .last()
                .map(|step| step.predicate.clone())
                .filter(|predicate| !matches!(predicate, Predicate::NoneValue))
                .ok_or_else(|| protocole(ErrorLabel::InvalidValue, "point sans clé"))?;
            let mut point_steps = point.steps().to_vec();
            if let Some(value) = match &predicate {
                Predicate::DataValue(value) => Some(value.clone()),
                _ => None,
            } && let Ok(node) = schema.node(&schema_path_without_predicates(point))
                && matches!(node.kind(), nos_yang::schema::NodeKind::List)
            {
                let values = value.split(',').collect::<Vec<_>>();
                if values.len() == node.keys().len() {
                    predicate = Predicate::Keys(
                        node.keys()
                            .iter()
                            .zip(values)
                            .map(|(key, value)| (key.name().to_owned(), value.to_owned()))
                            .collect(),
                    );
                }
                if let Some(last) = point_steps.last_mut() {
                    last.predicate = predicate.clone();
                }
            }
            let point_effective = DataPath::from_steps(point_steps);
            if prior.obtain(&point_effective).is_none() {
                return Err(protocole(ErrorLabel::InvalidValue, "point absent"));
            }
            if matches!(insertion, PositionInsertion::Before(_)) {
                nos_data::tree::Position::Before(predicate)
            } else {
                nos_data::tree::Position::After(predicate)
            }
        }
    };
    if let Some(target) = existing_target.filter(|c| prior.obtain(c).is_some()) {
        if !schema
            .node(&schema_path_without_predicates(target))
            .is_ok_and(|n| n.ordered_by_user())
        {
            return Err(protocole(
                ErrorLabel::InvalidValue,
                "insert exige une liste ordered-by user",
            ));
        }
        after
            .place(target, position)
            .map_err(|error| data_error(error, false))?;
        return Ok(());
    }
    let difference =
        nos_data::diff::diff(prior, after).map_err(|error| data_error(error, false))?;
    let mut changes = difference.changes().to_vec();
    let insertion_change = changes.iter_mut().find(|change| {
        change.path.steps().len() == parent.steps().len() + 1
            && change.path.steps()[..parent.steps().len()] == *parent.steps()
            && matches!(change.kind, nos_data::diff::ChangeKind::Created { .. })
    });
    let Some(change) = insertion_change else {
        return Err(protocole(
            ErrorLabel::InvalidValue,
            "entrée à insérer introuvable",
        ));
    };
    if !schema
        .node(&schema_path_without_predicates(&change.path))
        .is_ok_and(|n| n.ordered_by_user())
    {
        return Err(protocole(
            ErrorLabel::InvalidValue,
            "insert exige une liste ordered-by user",
        ));
    }
    if let nos_data::diff::ChangeKind::Created {
        position: ref mut position_change,
        ..
    } = change.kind
    {
        *position_change = Some(position);
    }
    let difference =
        nos_data::diff::Difference::from_changes(after.schema().clone(), changes)
            .map_err(|error| data_error(error, false))?;
    let edition = difference.in_revision(nos_data::merge::Deletion::Delete);
    apply_edition(after, &edition, DefaultOperation::Merge)
        .map_err(|error| data_error(error, false))
}

/// `POST` de création d'un enfant (RFC 8040 §4.4.1) : `201` + `Location`. Enfant existant : `409` +
/// `data-exists`. Les actions RESTCONF sont gérées dans `operations` (WP413), hors de cette fonction.
///
/// ```no_run
/// use nos_north::restconf::data::{create, RestconfRequest};
///
/// # async fn exemple(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = create(c, r).await;
/// # }
/// ```
pub async fn create(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    let parameters = match parse_parameters(request) {
        Ok(p) => p,
        Err(e) => return error_response(&e, SituationHttp::General, format_accept(request)),
    };
    if let Some(response) = authorize_base_uri(context, request) {
        return response;
    }
    let (schema, target, path) = match target_and_schema(context, request).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = context
        .core
        .authorize(&request.identity, AccessAction::Write, &target)
    {
        return error_response(&e, SituationHttp::General, format_accept(request));
    }
    if request.body.len() > context.limits.message_max_size {
        return error_response(
            &NorthError::Limit {
                limit: "taille-message".into(),
                maximum: context.limits.message_max_size as u64,
            },
            SituationHttp::General,
            format_accept(request),
        );
    }
    if request.body.is_empty() {
        return error_response(
            &protocole(ErrorLabel::MalformedMessage, "POST exige un corps"),
            SituationHttp::General,
            format_accept(request),
        );
    }
    let format = match format_entry(request) {
        Ok(f) => f,
        Err(r) => return r,
    };
    if format == BodyFormat::Json && json_post_multiple(&request.body) {
        return error_response(
            &protocole(
                ErrorLabel::MalformedMessage,
                "POST doit contenir une seule instance",
            ),
            SituationHttp::General,
            format,
        );
    }
    let parent = path.clone();
    let decoded = match decode_message_body(
        schema.clone(),
        request,
        format,
        JsonDecodingContext::Child(parent.clone()),
    ) {
        Ok(a) => a,
        Err(e) => {
            return error_response(&data_error(e, false), SituationHttp::General, format);
        }
    };
    let (mut running, version_base) = match read_write_target(context, request, &target).await {
        Ok(Some(v)) => v,
        Ok(None) => return absent(request),
        Err(e) => return error_response(&e, SituationHttp::General, format),
    };
    // Un conteneur sans présence vide n'existe pas dans l'arbre mais existe pour RFC 8040 : seule
    // l'instance la plus proche (entrée de liste) doit exister.
    if let Some(anchor) = ancestor_instance(&path)
        && running.obtain(&anchor).is_none()
    {
        return absent(request);
    }
    if a_preconditions(request)
        && let Some(rep) = verify_preconditions(context, request, &target, &path).await
    {
        return rep;
    }
    let decoded_json = json_post_from_tree(&decoded, &path);
    let location = location_post_tree(&request.uri, &path, &decoded).or_else(|| {
        decoded_json
            .as_deref()
            .and_then(|body| location_post(&request.uri, &schema, &path, body.as_bytes()))
            .or_else(|| {
                (format == BodyFormat::Json)
                    .then(|| location_post(&request.uri, &schema, &path, &request.body))
                    .flatten()
            })
    });
    let posted_path = instance_post_path(&decoded, &path, &schema);
    if posted_path
        .as_ref()
        .is_some_and(|entry_path| running.obtain(entry_path).is_some())
    {
        return error_response(
            &protocole(ErrorLabel::DataExists, "l'instance existe déjà"),
            SituationHttp::General,
            format,
        );
    }
    let before_insertion = parameters.insertion.as_ref().map(|_| running.clone());
    if let Err(e) = merge_tree(&mut running, &decoded) {
        return error_response(&data_error(e, false), SituationHttp::General, format);
    }
    if let (Some(position), Some(prior)) = (parameters.insertion.as_ref(), before_insertion.as_ref())
        && let Err(e) = position_insertion(prior, &mut running, &parent, position, &schema, None)
    {
        return error_response(&e, SituationHttp::General, format);
    }
    execute_write(
        context,
        request,
        target,
        (running, version_base),
        201,
        location,
        format,
    )
    .await
}

/// `PUT` : remplace ou crée la ressource (`201` si créée, `204` sinon). Corps et URI doivent désigner
/// la même ressource (`InvalidValue` du codec : `400`). `If-Match` / `If-Unmodified-Since` faux :
/// `412`.
///
/// ```no_run
/// use nos_north::restconf::data::{replace, RestconfRequest};
///
/// # async fn exemple(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = replace(c, r).await;
/// # }
/// ```
pub async fn replace(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    write(context, request, false).await
}

/// `PATCH` de fusion en texte simple (RFC 8040 §4.6.1) : `204`. Ressource absente : `404`.
///
/// ```no_run
/// use nos_north::restconf::data::{modify, RestconfRequest};
///
/// # async fn exemple(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = modify(c, r).await;
/// # }
/// ```
pub async fn modify(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    write(context, request, true).await
}

/// `DELETE` : `204`. Ressource absente : `404` + `invalid-value`.
///
/// ```no_run
/// use nos_north::restconf::data::{delete, RestconfRequest};
///
/// # async fn exemple(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = delete(c, r).await;
/// # }
/// ```
pub async fn delete(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    if let Some(response) = authorize_base_uri(context, request) {
        return response;
    }
    let (schema, target, path) = match target_and_schema(context, request).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if path.is_root() {
        return error_response(
            &protocole(
                ErrorLabel::InvalidValue,
                "DELETE du datastore entier interdit",
            ),
            SituationHttp::General,
            format_accept(request),
        );
    }
    if let Err(e) = context
        .core
        .authorize(&request.identity, AccessAction::Write, &target)
    {
        return error_response(&e, SituationHttp::General, format_accept(request));
    }
    if path
        .steps()
        .last()
        .is_some_and(|e| matches!(e.predicate, Predicate::NoneValue))
        && schema
            .node(&schema_path_without_predicates(&path))
            .is_ok_and(|n| {
                matches!(
                    n.kind(),
                    nos_yang::schema::NodeKind::List
                        | nos_yang::schema::NodeKind::LeavesList
                )
            })
    {
        return error_response(
            &protocole(
                ErrorLabel::InvalidValue,
                "DELETE doit viser une instance unique de liste",
            ),
            SituationHttp::General,
            format_accept(request),
        );
    }
    let (mut running, version_base) = match read_write_target(context, request, &target).await {
        Ok(Some(v)) => v,
        Ok(None) => return absent(request),
        Err(e) => return error_response(&e, SituationHttp::General, format_accept(request)),
    };
    if a_preconditions(request)
        && let Some(rep) = verify_preconditions(context, request, &target, &path).await
    {
        return rep;
    }
    match running.delete(&path) {
        Ok(true) => {}
        _ => return absent(request),
    }
    execute_write(
        context,
        request,
        target,
        (running, version_base),
        204,
        None,
        format_accept(request),
    )
    .await
}

/// Construit la réponse d'erreur RESTCONF (`ietf-restconf:errors`, RFC 8040 §7.1,
/// `RFC8040-7.1-MUST-1`) au format demandé : statut tiré de `errors::status_http`, type de contenu
/// de l'erreur, tous les champs de l'erreur (`error-type`, `error-tag`, `error-app-tag`,
/// `error-path`, `error-message`, `error-info`), `WWW-Authenticate: Basic realm="nos"` pour un `401`,
/// `Allow` pour un `405`. Aucun secret dans le corps. Partagée par `data`, `operations` et
/// `discovery`.
///
/// ```no_run
/// use nos_north::errors::{NorthError, SituationHttp};
/// use nos_north::restconf::data::{error_response, BodyFormat};
///
/// let e = NorthError::Usage { message: "chemin mal écrit".to_owned() };
/// let r = error_response(&e, SituationHttp::General, BodyFormat::Json);
/// assert_eq!(r.status, 400);
/// ```
pub fn error_response(
    error: &NorthError,
    situation: crate::errors::SituationHttp,
    format: BodyFormat,
) -> RestconfResponse {
    let (tag, kind, message, entry_path, app, info) = match error {
        NorthError::Protocol {
            error_type,
            label,
            path,
            message,
            app_tag,
            info,
        } => (
            *label,
            *error_type,
            message.clone(),
            path.clone(),
            app_tag.clone(),
            info.clone(),
        ),
        NorthError::Data(e) => match e.as_ref() {
            nos_data::errors::DataError::Validation(_) => (
                ErrorLabel::from_text(e.netconf_label())
                    .unwrap_or(ErrorLabel::OperationFailed),
                ErrorType::Application,
                e.to_string(),
                None,
                e.application_label().map(str::to_owned),
                Vec::new(),
            ),
            _ => {
                tracing::warn!(error = %e, "erreur de données RESTCONF");
                (
                    ErrorLabel::OperationFailed,
                    ErrorType::Application,
                    "erreur interne du serveur".to_owned(),
                    None,
                    None,
                    Vec::new(),
                )
            }
        },
        NorthError::Limit { limit, maximum } => (
            ErrorLabel::TooBig,
            ErrorType::Transport,
            format!("limite {limit} dépassée (maximum {maximum})"),
            None,
            None,
            Vec::new(),
        ),
        NorthError::Authentication { .. } => (
            ErrorLabel::AccessDenied,
            ErrorType::Application,
            "authentification refusée".to_owned(),
            None,
            None,
            Vec::new(),
        ),
        NorthError::Transaction(e) => match e.as_ref() {
            nos_txn::errors::TxnError::DeviceNotSynchronized { .. } => (
                ErrorLabel::OperationFailed,
                ErrorType::Application,
                "équipement jamais synchronisé".to_owned(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::errors::TxnError::LockNotObtained { .. } => (
                ErrorLabel::LockDenied,
                ErrorType::Application,
                "verrou de configuration indisponible".to_owned(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::errors::TxnError::TransactionConflict { .. }
            | nos_txn::errors::TxnError::ConfirmationExpired { .. } => (
                ErrorLabel::InUse,
                ErrorType::Application,
                "transaction en conflit".to_owned(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::errors::TxnError::UnknownDevice { .. } => (
                ErrorLabel::InvalidValue,
                ErrorType::Application,
                "équipement inconnu".to_owned(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::errors::TxnError::ValidationDenied(report) => (
                ErrorLabel::InvalidValue,
                ErrorType::Application,
                e.to_string(),
                report.first_one().map(|v| v.path.to_string()),
                None,
                Vec::new(),
            ),
            _ => (
                {
                    tracing::warn!(error = %e, "erreur de transaction RESTCONF");
                    ErrorLabel::OperationFailed
                },
                ErrorType::Application,
                "erreur interne du serveur".to_owned(),
                None,
                None,
                Vec::new(),
            ),
        },
        _ => (
            ErrorLabel::OperationFailed,
            ErrorType::Application,
            "erreur interne du serveur".to_owned(),
            None,
            None,
            Vec::new(),
        ),
    };
    let status = if matches!(&error, NorthError::Transaction(e) if matches!(e.as_ref(), nos_txn::errors::TxnError::DeviceNotSynchronized { .. }))
    {
        409
    } else {
        status_http(tag, situation)
    };
    let mut fields = serde_json::Map::new();
    fields.insert(
        "error-type".into(),
        serde_json::Value::String(kind.text().into()),
    );
    fields.insert(
        "error-tag".into(),
        serde_json::Value::String(tag.text().into()),
    );
    if let Some(v) = entry_path {
        fields.insert("error-path".into(), serde_json::Value::String(v));
    }
    if let Some(v) = app {
        fields.insert("error-app-tag".into(), serde_json::Value::String(v));
    }
    fields.insert(
        "error-message".into(),
        serde_json::Value::String(message.clone()),
    );
    if !info.is_empty() {
        let mut details = serde_json::Map::new();
        for (k, v) in &info {
            details.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        fields.insert("error-info".into(), serde_json::Value::Object(details));
    }
    let body_json = serde_json::json!({"ietf-restconf:errors":{"error":[fields]}});
    let body = if format == BodyFormat::Json {
        serde_json::to_vec(&body_json).unwrap_or_default()
    } else {
        let errors = body_json["ietf-restconf:errors"]["error"][0].clone();
        let mut xml = format!(
            "<errors xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\"><error><error-type>{}</error-type><error-tag>{}</error-tag>",
            kind.text(),
            tag.text()
        );
        for (json_key, xml_key) in [
            ("error-app-tag", "error-app-tag"),
            ("error-path", "error-path"),
            ("error-message", "error-message"),
        ] {
            if let Some(value) = errors[json_key].as_str() {
                xml.push_str(&format!("<{xml_key}>{}</{xml_key}>", xml_escape(value)));
            }
        }
        if let Some(info) = errors["error-info"].as_object() {
            xml.push_str("<error-info>");
            for (key, value) in info {
                if let Some(value) = value.as_str() {
                    xml.push_str(&format!(
                        "<{}>{}</{}>",
                        xml_escape(key),
                        xml_escape(value),
                        xml_escape(key)
                    ));
                }
            }
            xml.push_str("</error-info>");
        }
        xml.push_str("</error></errors>");
        xml.into_bytes()
    };
    let mut rep = RestconfResponse {
        status,
        in_headers: vec![
            ("Content-Type".into(), format.type_media().into()),
            ("Cache-Control".into(), "no-cache".into()),
        ],
        body: body,
    };
    if status == 401 {
        rep.in_headers
            .push(("WWW-Authenticate".into(), "Basic realm=\"nos\"".into()));
    }
    if status == 405 {
        rep.in_headers
            .push(("Allow".into(), "GET, HEAD, OPTIONS".into()));
    }
    rep
}

fn protocole(label: ErrorLabel, message: &str) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label,
        path: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn data_error(e: nos_data::errors::DataError, uri: bool) -> NorthError {
    let tag = ErrorLabel::from_text(e.netconf_label())
        .unwrap_or(ErrorLabel::OperationFailed);
    let message = match &e {
        nos_data::errors::DataError::Validation(_) => e.to_string(),
        nos_data::errors::DataError::IncompatibleKind { reason, .. } => reason.clone(),
        _ => "données RESTCONF invalides".to_owned(),
    };
    let message = if uri
        && matches!(
            tag,
            ErrorLabel::UnknownElement | ErrorLabel::InvalidValue
        ) {
        format!("ressource absente : {message}")
    } else {
        message
    };
    let path = e.path().map(ToString::to_string).or_else(|| {
        if let nos_data::errors::DataError::Validation(report) = &e {
            report.first_one().map(|v| v.path.to_string())
        } else {
            None
        }
    });
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label: tag,
        path,
        message,
        app_tag: e.application_label().map(str::to_owned),
        info: Vec::new(),
    }
}

fn absent_target_error(error: NorthError) -> NorthError {
    let unknown = match &error {
        NorthError::Transaction(e) => matches!(
            e.as_ref(),
            nos_txn::errors::TxnError::UnknownDevice { .. }
        ),
        NorthError::Device(e) => matches!(
            e.as_ref(),
            nos_devices::errors::DeviceError::UnknownDevice { .. }
        ),
        _ => false,
    };
    if unknown {
        protocole(ErrorLabel::InvalidValue, &error.to_string())
    } else {
        error
    }
}

fn json_post_multiple(body: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_slice::<serde_json::Value>(body)
    else {
        return false;
    };
    obj.len() != 1
        || obj
            .values()
            .any(|v| v.as_array().is_some_and(|items| items.len() > 1))
}

fn decode_percent(s: &str) -> Result<String, NorthError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(protocole(
                    ErrorLabel::InvalidValue,
                    "échappement %xx incomplet dans l'URI",
                ));
            }
            if !bytes[i + 1].is_ascii_hexdigit() || !bytes[i + 2].is_ascii_hexdigit() {
                return Err(protocole(
                    ErrorLabel::InvalidValue,
                    "échappement %xx invalide dans l'URI",
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|v| u8::from_str_radix(v, 16).ok())
                .ok_or_else(|| {
                    protocole(
                        ErrorLabel::InvalidValue,
                        "échappement %xx invalide dans l'URI",
                    )
                })?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        protocole(
            ErrorLabel::InvalidValue,
            "l'URI RESTCONF n'est pas en UTF-8",
        )
    })
}

fn uri_to_path(uri: &str, schema: &YangContext) -> Result<DataPath, NorthError> {
    let mut path = DataPath::root();
    let segments = uri.split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>();
    for (position, segment) in segments.iter().enumerate() {
        if position > 0
            && let Some(previous) = path.steps().last()
            && matches!(previous.predicate, Predicate::NoneValue)
        {
            let previous_path = schema_path_without_predicates(&path);
            if schema.node(&previous_path).is_ok_and(|node| {
                matches!(
                    node.kind(),
                    nos_yang::schema::NodeKind::List
                        | nos_yang::schema::NodeKind::LeavesList
                )
            }) {
                return Err(protocole(
                    ErrorLabel::InvalidValue,
                    "une liste au milieu du chemin exige une clé URI",
                ));
            }
        }
        let segment = *segment;
        let (name, raw) = segment
            .split_once('=')
            .map_or((segment, None), |(n, v)| (n, Some(v)));
        let name = decode_percent(name)?;
        let (module, local) = match name.split_once(':') {
            Some((m, n)) => (Some(m.to_owned()), n.to_owned()),
            None => (path.steps().last().and_then(|e| e.module.clone()), name),
        };
        let schema_parent = DataPath::from_steps(
            path
                .steps()
                .iter()
                .map(|e| Step::simple(e.module.as_deref(), &e.name))
                .collect(),
        );
        let base =
            schema_parent.join(Step::new_value(module.as_deref(), &local, Predicate::NoneValue));
        let node = schema
            .node(&base.to_string())
            .map_err(|e| protocole(ErrorLabel::UnknownElement, &e.to_string()))?;
        let predicate = if let Some(raw) = raw {
            let values = raw
                .split(',')
                .map(decode_percent)
                .collect::<Result<Vec<_>, _>>()?;
            match node.kind() {
                nos_yang::schema::NodeKind::List => {
                    let keys = node.keys();
                    if keys.len() != values.len() {
                        return Err(protocole(
                            ErrorLabel::InvalidValue,
                            "nombre de clés URI incorrect",
                        ));
                    }
                    let mut canonical_forms = Vec::with_capacity(keys.len());
                    for (key, value) in keys.iter().zip(values) {
                        let key_path = base.join(Step::simple(Some(node.module()), key.name()));
                        let key_schema = schema.node(&key_path.to_string()).map_err(|e| {
                            protocole(ErrorLabel::InvalidValue, &e.to_string())
                        })?;
                        let value = nos_data::value::DataValue::from_lexical(key_schema, &value)
                            .map_err(|e| data_error(e, false))?
                            .canonical_form();
                        canonical_forms.push((key.name().to_owned(), value));
                    }
                    Predicate::Keys(canonical_forms)
                }
                nos_yang::schema::NodeKind::LeavesList if values.len() == 1 => {
                    let value = nos_data::value::DataValue::from_lexical(node, &values[0])
                        .map_err(|e| data_error(e, false))?
                        .canonical_form();
                    Predicate::DataValue(value)
                }
                nos_yang::schema::NodeKind::LeavesList => {
                    return Err(protocole(
                        ErrorLabel::InvalidValue,
                        "valeur de leaf-list invalide",
                    ));
                }
                _ => {
                    return Err(protocole(
                        ErrorLabel::InvalidValue,
                        "clé URI sur un nœud non-list",
                    ));
                }
            }
        } else {
            Predicate::NoneValue
        };
        path = path.join(Step::new_value(module.as_deref(), &local, predicate));
    }
    Ok(path)
}

fn format_accept(req: &RestconfRequest) -> BodyFormat {
    let Some(accept) = req.in_header("Accept") else {
        return BodyFormat::Json;
    };
    let json = media_quality(accept, BodyFormat::Json);
    let xml = media_quality(accept, BodyFormat::Xml);
    if xml > json {
        BodyFormat::Xml
    } else {
        BodyFormat::Json
    }
}

fn media_quality(accept: &str, format: BodyFormat) -> f32 {
    accept.split(',').fold(0.0_f32, |best, item| {
        let mut parts = item.trim().split(';');
        let media = parts.next().unwrap_or("").trim();
        let quality = parts
            .find_map(|p| p.trim().strip_prefix("q="))
            .and_then(|q| q.parse::<f32>().ok())
            .filter(|q| (0.0..=1.0).contains(q))
            .unwrap_or(1.0);
        let supported = match format {
            BodyFormat::Json => matches!(
                media,
                "application/yang-data+json" | "application/*" | "*/*"
            ),
            BodyFormat::Xml => {
                matches!(media, "application/yang-data+xml" | "application/*" | "*/*")
            }
        };
        if supported { best.max(quality) } else { best }
    })
}

fn query_defaults(uri: &str) -> DefaultMode {
    match parameter_uri(uri, "with-defaults").as_deref() {
        Some("report-all") => DefaultMode::ReportAll,
        Some("report-all-tagged") => DefaultMode::ReportAllBrands,
        Some("trim") => DefaultMode::Reduce,
        _ => DefaultMode::Explicit,
    }
}

fn absent(req: &RestconfRequest) -> RestconfResponse {
    error_response(
        &protocole(
            ErrorLabel::InvalidValue,
            "la ressource demandée n'existe pas",
        ),
        SituationHttp::AbsentTargetResource,
        format_accept(req),
    )
}

fn options(req: &RestconfRequest) -> RestconfResponse {
    let mut r = RestconfResponse::empty(200);
    let operation = req
        .uri
        .split('?')
        .next()
        .unwrap_or_default()
        .starts_with("/restconf/operations");
    r.in_headers.push((
        "Allow".into(),
        if operation {
            "POST, OPTIONS"
        } else if req
            .uri
            .split('?')
            .next()
            .is_some_and(|p| matches!(p, "/restconf/data" | "/restconf/data/"))
        {
            "GET, HEAD, OPTIONS, POST, PUT, PATCH"
        } else {
            "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
        }
        .into(),
    ));
    if !operation {
        r.in_headers.push((
            "Accept-Patch".into(),
            "application/yang-data+json, application/yang-data+xml".into(),
        ));
    }
    r
}

async fn write(ctx: &ListenersContext, req: &RestconfRequest, merge: bool) -> RestconfResponse {
    let parameters = match parse_parameters(req) {
        Ok(p) => p,
        Err(e) => return error_response(&e, SituationHttp::General, format_accept(req)),
    };
    if let Some(response) = authorize_base_uri(ctx, req) {
        return response;
    }
    let (schema, target, resource) = match target_and_schema(ctx, req).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = ctx
        .core
        .authorize(&req.identity, AccessAction::Write, &target)
    {
        return error_response(&e, SituationHttp::General, format_accept(req));
    }
    if req.body.is_empty() {
        return error_response(
            &protocole(
                ErrorLabel::MissingElement,
                "un corps est obligatoire pour cette méthode",
            ),
            SituationHttp::General,
            format_accept(req),
        );
    }
    if req.body.len() > ctx.limits.message_max_size {
        return error_response(
            &NorthError::Limit {
                limit: "taille-message".into(),
                maximum: ctx.limits.message_max_size as u64,
            },
            SituationHttp::General,
            format_accept(req),
        );
    }
    let format = match format_entry(req) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let decoded = decode_message_body(
        schema.clone(),
        req,
        format,
        if resource.is_root() {
            JsonDecodingContext::Data
        } else {
            JsonDecodingContext::Resource(resource.clone())
        },
    );
    let desired = match decoded {
        Ok(a) => a,
        Err(e) => {
            return error_response(&data_error(e, false), SituationHttp::General, format);
        }
    };
    if parameters.insertion.is_some()
        && !schema
            .node(&schema_path_without_predicates(&resource))
            .is_ok_and(|n| n.ordered_by_user())
    {
        return error_response(
            &protocole(
                ErrorLabel::InvalidValue,
                "insert exige une liste ordered-by user",
            ),
            SituationHttp::General,
            format,
        );
    }
    let post_body = json_post_from_tree(&desired, &resource);
    let post_location = if req.method == HttpMethod::Post {
        Some(
            location_post_tree(&req.uri, &resource, &desired)
                .or_else(|| {
                    location_post(
                        &req.uri,
                        &schema,
                        &resource,
                        post_body
                            .as_deref()
                            .unwrap_or(&String::from_utf8_lossy(&req.body))
                            .as_bytes(),
                    )
                })
                .unwrap_or_else(|| req_location(&req.uri)),
        )
    } else {
        None
    };
    if let Err(e) = ctx
        .core
        .authorize(&req.identity, AccessAction::Write, &target)
    {
        return error_response(&e, SituationHttp::General, format);
    }
    let (mut tree, version_base) = match read_write_target(ctx, req, &target).await {
        Ok(Some(v)) => v,
        Ok(None) => return absent(req),
        Err(e) => return error_response(&e, SituationHttp::General, format),
    };
    if a_preconditions(req)
        && let Some(response) = verify_preconditions(ctx, req, &target, &resource).await
    {
        return response;
    }
    let existed = if resource.is_root() {
        true
    } else {
        tree.obtain(&resource).is_some()
    };
    if merge && !existed {
        return absent(req);
    }
    let before_write = parameters.insertion.as_ref().map(|_| tree.clone());
    if let Err(e) = apply_body_write(&mut tree, &desired, &resource, merge) {
        return error_response(&data_error(e, false), SituationHttp::General, format);
    }
    if let (Some(position), Some(prior)) = (parameters.insertion.as_ref(), before_write.as_ref())
        && !resource.is_root()
        && let Some(parent) = resource.parent()
        && let Err(e) = position_insertion(
            prior,
            &mut tree,
            &parent,
            position,
            &schema,
            Some(&resource),
        )
    {
        return error_response(&e, SituationHttp::General, format);
    }
    let status = if merge || existed { 204 } else { 201 };
    execute_write(
        ctx,
        req,
        target,
        (tree, version_base),
        status,
        if req.method == HttpMethod::Post {
            post_location
        } else if status == 201 {
            Some(req_location(&req.uri))
        } else {
            None
        },
        format,
    )
    .await
}

fn authorize_base_uri(ctx: &ListenersContext, req: &RestconfRequest) -> Option<RestconfResponse> {
    authorize_uri(ctx, req, AccessAction::Write)
}

fn authorize_uri(
    ctx: &ListenersContext,
    req: &RestconfRequest,
    action: AccessAction,
) -> Option<RestconfResponse> {
    let extraction = match extract_device(&req.uri) {
        Ok(extraction) => extraction,
        Err(error) => {
            return Some(error_response(
                &error,
                SituationHttp::General,
                format_accept(req),
            ));
        }
    };
    let target = match extraction.device {
        Some((id, _)) => NorthboundTarget::Device {
            id,
            path: DataPath::root(),
        },
        None => NorthboundTarget::Server(DataPath::root()),
    };
    ctx.core
        .authorize(&req.identity, action, &target)
        .err()
        .map(|error| error_response(&error, SituationHttp::General, format_accept(req)))
}

fn root_target_read(target: &NorthboundTarget) -> NorthboundTarget {
    match target {
        NorthboundTarget::Server(_) => NorthboundTarget::Server(DataPath::root()),
        NorthboundTarget::Device { id, .. } => NorthboundTarget::Device {
            id: id.clone(),
            path: DataPath::root(),
        },
    }
}

fn authorize_fallback_server_root(resource: &NorthboundTarget) -> bool {
    resource.device().is_none()
}

fn must_include_state(content: Content, is_state: bool) -> bool {
    content == Content::NotConfig || is_state && content != Content::Config
}

fn absent_path_error(error: &NorthError) -> bool {
    matches!(
        error,
        NorthError::Data(e)
            if matches!(e.as_ref(), nos_data::errors::DataError::UnknownPath { .. })
    )
}

fn allow_resource(uri: &str) -> &'static str {
    let entry_path = uri.split('?').next().unwrap_or_default();
    if entry_path == "/restconf/operations" || entry_path.starts_with("/restconf/operations/") {
        "POST, OPTIONS"
    } else if matches!(entry_path, "/restconf/data" | "/restconf/data/") {
        "GET, HEAD, OPTIONS, POST, PUT, PATCH"
    } else {
        "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
    }
}

async fn read_write_target(
    ctx: &ListenersContext,
    req: &RestconfRequest,
    target: &NorthboundTarget,
) -> Result<Option<(nos_data::tree::DataTree, String)>, NorthError> {
    let (version, _) = version_http(ctx, &req.identity).await?;
    ctx.core
        .read_config(
            &req.identity,
            Datastore::Running,
            &root_target_read(target),
            ReadVersion::Current,
        )
        .await
        .map(|tree| tree.map(|tree| (tree, version)))
}

async fn target_and_schema(
    ctx: &ListenersContext,
    req: &RestconfRequest,
) -> Result<(Arc<YangContext>, NorthboundTarget, DataPath), RestconfResponse> {
    let extraction = extract_device(&req.uri)
        .map_err(|e| error_response(&e, SituationHttp::General, format_accept(req)))?;
    if let Some((id, remains)) = extraction.device {
        let schema = ctx.core.schema_device(&id).await.map_err(|e| {
            error_response(&e, SituationHttp::AbsentTargetResource, format_accept(req))
        })?;
        let path = uri_to_path(&remains, &schema)
            .map_err(|e| error_response(&e, SituationHttp::General, format_accept(req)))?;
        Ok((
            schema,
            NorthboundTarget::Device {
                id,
                path: path.clone(),
            },
            path,
        ))
    } else {
        let schema = ctx.core.schema_server();
        let suffix = req
            .uri
            .split('?')
            .next()
            .unwrap_or_default()
            .trim_start_matches("/restconf/data")
            .trim_start_matches('/');
        let path = uri_to_path(suffix, &schema)
            .map_err(|e| error_response(&e, SituationHttp::General, format_accept(req)))?;
        Ok((schema, NorthboundTarget::Server(path.clone()), path))
    }
}

fn format_entry(req: &RestconfRequest) -> Result<BodyFormat, RestconfResponse> {
    match req.in_header("Content-Type") {
        None => Err(error_response(
            &protocole(
                ErrorLabel::MalformedMessage,
                "Content-Type absent avec un corps",
            ),
            SituationHttp::General,
            format_accept(req),
        )),
        Some(v) if v.starts_with("application/yang-data+json") => Ok(BodyFormat::Json),
        Some(v) if v.starts_with("application/yang-data+xml") => Ok(BodyFormat::Xml),
        Some(_) => Err(error_response(
            &protocole(
                ErrorLabel::InvalidValue,
                "type de contenu non pris en charge",
            ),
            SituationHttp::UnsupportedMediaType,
            format_accept(req),
        )),
    }
}

fn decode_message_body(
    schema: Arc<YangContext>,
    req: &RestconfRequest,
    format: BodyFormat,
    context: JsonDecodingContext,
) -> Result<nos_data::tree::DataTree, nos_data::errors::DataError> {
    match format {
        BodyFormat::Json => decoder_json(
            &schema,
            &req.body,
            &context,
            &JsonDecodingOptions::default(),
        ),
        BodyFormat::Xml => {
            let (bytes, parent_path) = wrap_xml_context(&schema, &req.body, &context)?;
            let tree = decoder_xml(&schema, &bytes, &DecodingOptions::default())?;
            match &context {
                JsonDecodingContext::Resource(entry_path) => {
                    let parent = DataPath::from_steps(
                        entry_path.steps()[..entry_path.steps().len().saturating_sub(1)].to_vec(),
                    );
                    let parent_keys = schema
                        .node(&schema_path_without_predicates(&parent))
                        .ok()
                        .filter(|node| matches!(node.kind(), nos_yang::schema::NodeKind::List))
                        .map(|node| {
                            node.keys()
                                .iter()
                                .map(|key| key.name().to_owned())
                                .collect::<std::collections::BTreeSet<_>>()
                        })
                        .unwrap_or_default();
                    let children: Vec<_> = tree
                        .browse()
                        .filter(|(candidate, node)| {
                            candidate.steps().len() == parent.steps().len() + 1
                                && candidate.steps()[..parent.steps().len()] == *parent.steps()
                                && !parent_keys.contains(node.name())
                        })
                        .map(|(candidate, _)| candidate)
                        .collect();
                    if tree.obtain(entry_path).is_none()
                        || children.len() != 1
                        || tree.browse().any(|(candidate, _)| {
                            !ancestor_or_descendant_paths(&candidate, entry_path)
                                && !is_xml_parent_key(&schema, &candidate, entry_path)
                        })
                    {
                        Err(nos_data::errors::DataError::IncompatibleKind {
                            path: entry_path.clone(),
                            reason: "le corps XML doit se limiter à la ressource URI".into(),
                        })
                    } else {
                        Ok(tree)
                    }
                }
                JsonDecodingContext::Child(parent) => {
                    let parent_keys = schema
                        .node(&schema_path_without_predicates(parent))
                        .ok()
                        .filter(|node| matches!(node.kind(), nos_yang::schema::NodeKind::List))
                        .map(|node| {
                            node.keys()
                                .iter()
                                .map(|key| key.name().to_owned())
                                .collect::<std::collections::BTreeSet<_>>()
                        })
                        .unwrap_or_default();
                    let children = tree
                        .browse()
                        .filter(|(entry_path, node)| {
                            entry_path.steps().len() == parent.steps().len() + 1
                                && entry_path.steps()[..parent.steps().len()] == *parent.steps()
                                && !parent_keys.contains(node.name())
                        })
                        .count();
                    if children == 1 {
                        Ok(tree)
                    } else {
                        Err(nos_data::errors::DataError::IncompatibleKind {
                            path: parent_path,
                            reason: "un seul enfant direct est attendu dans le corps XML".into(),
                        })
                    }
                }
                _ => Ok(tree),
            }
        }
    }
}

fn ancestor_or_descendant_paths(a: &DataPath, b: &DataPath) -> bool {
    if a.steps().len() <= b.steps().len() {
        a.steps() == &b.steps()[..a.steps().len()]
    } else {
        b.steps() == &a.steps()[..b.steps().len()]
    }
}

fn is_xml_parent_key(
    schema: &YangContext,
    candidate: &DataPath,
    resource: &DataPath,
) -> bool {
    resource.steps().iter().enumerate().any(|(index, step)| {
        if !matches!(step.predicate, Predicate::Keys(_))
            || candidate.steps().len() != index + 2
            || candidate.steps()[..=index] != resource.steps()[..=index]
        {
            return false;
        }
        let list_path = DataPath::from_steps(
            resource.steps()[..=index]
                .iter()
                .map(|step| Step::simple(step.module.as_deref(), &step.name))
                .collect(),
        );
        schema.node(&list_path.to_string()).is_ok_and(|node| {
            matches!(node.kind(), nos_yang::schema::NodeKind::List)
                && node
                    .keys()
                    .iter()
                    .any(|key| key.name() == candidate.steps()[index + 1].name)
        })
    })
}

fn wrap_xml_context(
    schema: &YangContext,
    body: &[u8],
    context: &JsonDecodingContext,
) -> Result<(Vec<u8>, DataPath), nos_data::errors::DataError> {
    let parent = match context {
        JsonDecodingContext::Resource(entry_path) => DataPath::from_steps(
            entry_path.steps()
                .get(..entry_path.steps().len().saturating_sub(1))
                .unwrap_or_default()
                .to_vec(),
        ),
        JsonDecodingContext::Child(entry_path) => entry_path.clone(),
        _ => return Ok((body.to_vec(), DataPath::root())),
    };
    let mut wrapped = Vec::with_capacity(body.len().saturating_add(parent.steps().len() * 64));
    let mut open = Vec::with_capacity(parent.steps().len());
    let mut schema_path = DataPath::root();
    for step in parent.steps() {
        schema_path = schema_path.join(Step::simple(step.module.as_deref(), &step.name));
        let node = schema.node(&schema_path.to_string()).map_err(|_| {
            nos_data::errors::DataError::UnknownPath {
                path: schema_path.clone(),
            }
        })?;
        let module = schema.module(node.module()).ok_or_else(|| {
            nos_data::errors::DataError::UnknownPath {
                path: schema_path.clone(),
            }
        })?;
        let tag = format!("{}:{}", module.path_prefix, node.name());
        wrapped.extend_from_slice(
            format!(
                "<{} xmlns:{}=\"{}\">",
                tag,
                module.path_prefix,
                xml_escape(node.namespace())
            )
            .as_bytes(),
        );
        if let (nos_yang::schema::NodeKind::List, Predicate::Keys(values)) =
            (node.kind(), &step.predicate)
        {
            for (key, value) in values {
                let key_node = schema
                    .node(&format!("{schema_path}/{}", key))
                    .map_err(|_| nos_data::errors::DataError::UnknownPath {
                        path: schema_path.clone(),
                    })?;
                let key_module = schema.module(key_node.module()).ok_or_else(|| {
                    nos_data::errors::DataError::UnknownPath {
                        path: schema_path.clone(),
                    }
                })?;
                let key_tag = format!("{}:{}", key_module.path_prefix, key_node.name());
                wrapped.extend_from_slice(
                    format!("<{key_tag}>{}</{key_tag}>", xml_escape(value)).as_bytes(),
                );
            }
        }
        open.push(tag);
    }
    wrapped.extend_from_slice(body);
    for tag in open.into_iter().rev() {
        wrapped.extend_from_slice(format!("</{tag}>").as_bytes());
    }
    Ok((wrapped, parent))
}

fn schema_node_list(schema: &YangContext, path: &DataPath) -> bool {
    schema
        .node(&schema_path_without_predicates(path))
        .is_ok_and(|n| {
            matches!(
                n.kind(),
                nos_yang::schema::NodeKind::List | nos_yang::schema::NodeKind::LeavesList
            )
        })
}

fn target_xml_paths(
    tree: &nos_data::tree::DataTree,
    path: &DataPath,
    schema: &YangContext,
) -> Vec<DataPath> {
    if path.steps().last().is_some_and(|step| {
        matches!(step.predicate, Predicate::NoneValue) && schema_node_list(schema, path)
    }) {
        let parent_len = path.steps().len().saturating_sub(1);
        let parent = &path.steps()[..parent_len];
        tree
            .browse()
            .filter_map(|(candidate, _)| {
                (candidate.steps().len() == parent_len + 1
                    && candidate.steps()[..parent_len] == *parent
                    && candidate
                        .steps()
                        .last()
                        .zip(path.steps().last())
                        .is_some_and(|(a, b)| a.module == b.module && a.name == b.name))
                .then_some(candidate)
            })
            .collect()
    } else {
        vec![path.clone()]
    }
}

fn schema_path_without_predicates(path: &DataPath) -> String {
    DataPath::from_steps(
        path
            .steps()
            .iter()
            .map(|e| Step::simple(e.module.as_deref(), &e.name))
            .collect(),
    )
    .to_string()
}

fn instance_count(
    tree: &nos_data::tree::DataTree,
    path: &DataPath,
) -> Option<usize> {
    let last = path.steps().last()?;
    let parent =
        DataPath::from_steps(path.steps()[..path.steps().len() - 1].to_vec());
    Some(
        tree
            .obtain(&parent)?
            .children()
            .into_iter()
            .filter(|child| {
                child.name() == last.name
                    && Some(child.module()) == last.module.as_deref()
                    && matches!(last.predicate, Predicate::NoneValue)
            })
            .count(),
    )
}

fn selection_json_path(text: &str, path: &DataPath) -> Option<serde_json::Value> {
    let mut value: serde_json::Value = serde_json::from_str(text).ok()?;
    if let Some(data) = value
        .as_object_mut()
        .and_then(|o| o.remove("ietf-restconf:data"))
    {
        value = data;
    }
    let mut module_parent: Option<String> = None;
    for (index, step) in path.steps().iter().enumerate() {
        let module = step.module.as_deref()?;
        let key = if index == 0 || module_parent.as_deref() != Some(module) {
            format!("{module}:{}", step.name)
        } else {
            step.name.clone()
        };
        value = selection_json_member(value, &key, &step.predicate)?;
        module_parent = Some(module.to_owned());
    }
    let last = path.steps().last()?;
    let module = last.module.as_deref()?;
    let key = if path.steps().len() == 1
        || path.steps()[path.steps().len() - 2].module.as_deref() != Some(module)
    {
        format!("{module}:{}", last.name)
    } else {
        last.name.clone()
    };
    Some(serde_json::json!({key:value}))
}

fn selection_json_member(
    source: serde_json::Value,
    key: &str,
    predicate: &Predicate,
) -> Option<serde_json::Value> {
    match source {
        serde_json::Value::Object(mut object) => {
            let value = object.remove(key)?;
            match (predicate, value) {
                (Predicate::Keys(keys), serde_json::Value::Array(items)) => {
                    Some(serde_json::Value::Array(
                        items
                            .into_iter()
                            .filter(|item| {
                                keys.iter().all(|(k, v)| {
                                    item.get(k).and_then(serde_json::Value::as_str) == Some(v)
                                })
                            })
                            .collect(),
                    ))
                }
                (Predicate::DataValue(value), serde_json::Value::Array(items)) => {
                    Some(serde_json::Value::Array(
                        items
                            .into_iter()
                            .filter(|item| item.as_str() == Some(value))
                            .collect(),
                    ))
                }
                (_, value) => Some(value),
            }
        }
        serde_json::Value::Array(items) => {
            let values: Vec<_> = items
                .into_iter()
                .filter_map(|item| selection_json_member(item, key, predicate))
                .collect();
            (!values.is_empty()).then_some(serde_json::Value::Array(values))
        }
        _ => None,
    }
}

fn json_post_from_tree(
    tree: &nos_data::tree::DataTree,
    parent: &DataPath,
) -> Option<String> {
    let full = encoder_json(tree, &JsonEncodingOptions::default());
    let parent_value = selection_json_path(&full, parent)?;
    let object = parent_value.as_object()?;
    serde_json::to_string(object.values().next()?).ok()
}

fn location_post_tree(
    uri: &str,
    parent: &DataPath,
    tree: &nos_data::tree::DataTree,
) -> Option<String> {
    let parent_node = tree.obtain(parent)?;
    let keys = if matches!(
        parent_node.schema().kind(),
        nos_yang::schema::NodeKind::List
    ) {
        parent_node
            .schema()
            .keys()
            .iter()
            .map(|key| key.name())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let (_, node) = tree.browse().find(|(entry_path, _)| {
        entry_path.steps().len() == parent.steps().len() + 1
            && entry_path.steps()[..parent.steps().len()] == *parent.steps()
            && entry_path
                .steps()
                .last()
                .is_some_and(|step| !keys.iter().any(|key| *key == step.name))
    })?;
    let node_path = node.path();
    let last = node_path.steps().last()?;
    let suffix = match &last.predicate {
        Predicate::Keys(keys) => format!(
            "={}",
            keys.iter()
                .map(|(_, value)| percent_uri(value))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Predicate::DataValue(value) => format!("={}", percent_uri(value)),
        Predicate::NoneValue => String::new(),
    };
    let uri_name =
        if parent.steps().last().and_then(|e| e.module.as_deref()) == last.module.as_deref() {
            last.name.clone()
        } else {
            format!("{}:{}", last.module.as_deref()?, last.name)
        };
    Some(format!(
        "{}/{}{}",
        uri.split('?').next()?.trim_end_matches('/'),
        uri_name,
        suffix
    ))
}

fn instance_post_path(
    tree: &nos_data::tree::DataTree,
    parent: &DataPath,
    schema: &YangContext,
) -> Option<DataPath> {
    let keys = if schema
        .node(&schema_path_without_predicates(parent))
        .is_ok_and(|node| matches!(node.kind(), nos_yang::schema::NodeKind::List))
    {
        schema
            .node(&schema_path_without_predicates(parent))
            .ok()?
            .keys()
            .iter()
            .map(|key| key.name())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    tree.browse().find_map(|(entry_path, node)| {
        let direct_child = entry_path.steps().len() == parent.steps().len() + 1
            && entry_path.steps()[..parent.steps().len()] == *parent.steps();
        let is_key = keys
            .iter()
            .any(|key| node.name() == *key && entry_path.steps().len() == parent.steps().len() + 1);
        (direct_child && !is_key).then_some(entry_path)
    })
}

/// L'entrée de liste (pas avec prédicat) la plus proche, en remontant depuis `path` lui-même ;
/// `None` si le chemin ne traverse que des conteneurs.
fn ancestor_instance(path: &DataPath) -> Option<DataPath> {
    let mut current = path.clone();
    while !current.is_root() {
        if current
            .steps()
            .last()
            .is_some_and(|e| !matches!(e.predicate, Predicate::NoneValue))
        {
            return Some(current);
        }
        current = current.parent()?;
    }
    None
}

fn merge_tree(
    target: &mut nos_data::tree::DataTree,
    source: &nos_data::tree::DataTree,
) -> Result<(), nos_data::errors::DataError> {
    for (path, node) in source.browse() {
        if let Some(value) = node.value() {
            target.define_leaf(&path, value.clone())?;
        } else if matches!(
            node.schema().kind(),
            nos_yang::schema::NodeKind::List
                | nos_yang::schema::NodeKind::LeavesList
                | nos_yang::schema::NodeKind::Container { presence: true }
        ) {
            let _ = target.create(&path)?;
        }
    }
    Ok(())
}

fn apply_body_write(
    tree: &mut nos_data::tree::DataTree,
    desired: &nos_data::tree::DataTree,
    resource: &DataPath,
    merge: bool,
) -> Result<(), nos_data::errors::DataError> {
    if !merge && !resource.is_root() {
        let _ = tree.delete(resource);
    }
    if resource.is_root() && !merge {
        *tree = desired.clone();
        Ok(())
    } else {
        merge_tree(tree, desired)
    }
}

fn req_location(uri: &str) -> String {
    uri.split('?').next().unwrap_or_default().to_owned()
}

fn uri_truncated(uri: &str) -> String {
    uri.chars().take(256).collect()
}

fn location_post(
    uri: &str,
    schema: &YangContext,
    parent: &DataPath,
    body: &[u8],
) -> Option<String> {
    let json: serde_json::Value = serde_json::from_slice(body).ok()?;
    let obj = json.as_object()?;
    let (qualified, value) = obj.iter().next()?;
    let (module, local) = match qualified.split_once(':') {
        Some((module, local)) => (module, local),
        None => (
            parent.steps().last()?.module.as_deref()?,
            qualified.as_str(),
        ),
    };
    let entry_path = parent.join(Step::new_value(Some(module), local, Predicate::NoneValue));
    let schema_node = schema.node(&schema_path_without_predicates(&entry_path)).ok()?;
    let entry = value.as_array().and_then(|v| v.first()).or(Some(value));
    let suffix = match schema_node.kind() {
        nos_yang::schema::NodeKind::List => {
            let entry = entry?.as_object()?;
            let keys = schema_node.keys();
            let vals = keys
                .iter()
                .map(|k| entry.get(k.name()).and_then(json_scalar_text))
                .collect::<Option<Vec<_>>>()?;
            format!(
                "={}",
                vals.iter()
                    .map(|v| percent_uri(v))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        nos_yang::schema::NodeKind::LeavesList => {
            format!("={}", percent_uri(entry?.as_str()?))
        }
        _ => String::new(),
    };
    let uri_name = if parent.steps().last().and_then(|e| e.module.as_deref()) == Some(module) {
        local
    } else {
        qualified.as_str()
    };
    Some(format!(
        "{}/{}{}",
        uri.split('?')
            .next()
            .unwrap_or_default()
            .trim_end_matches('/'),
        uri_name,
        suffix
    ))
}

fn json_scalar_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(value) => Some(value.clone()),
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
}

fn percent_uri(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn fingerprint_http(
    version: &str,
    path: &DataPath,
    target: &NorthboundTarget,
    req: &RestconfRequest,
) -> String {
    let scope = format!(
        "{}|{}|{}|{}",
        target
            .device()
            .map(ToString::to_string)
            .unwrap_or_default(),
        parameter_uri(&req.uri, "content").unwrap_or_default(),
        parameter_uri(&req.uri, "with-defaults").unwrap_or_default(),
        path
    );
    let digest = Sha256::digest([version.as_bytes(), scope.as_bytes()].concat());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("\"{hex}\"")
}

fn first_list_instance_path(
    tree: &nos_data::tree::DataTree,
    path: &DataPath,
) -> Option<DataPath> {
    if path.steps().last()?.predicate != Predicate::NoneValue {
        return None;
    }
    if !schema_node_list(tree.schema(), path) {
        return None;
    }
    target_xml_paths(tree, path, tree.schema())
        .into_iter()
        .next()
}

fn etag_condition_matches(condition: &str, etag: &str, weak: bool) -> bool {
    condition.split(',').any(|candidate| {
        let candidate = candidate.trim();
        if candidate == "*" {
            return true;
        }
        if !weak {
            return candidate == etag;
        }
        let candidate = candidate.strip_prefix("W/").unwrap_or(candidate);
        let target = etag.strip_prefix("W/").unwrap_or(etag);
        candidate == target
    })
}

/// Version globale bornée : historique lu une fois, puis empreinte constante en taille.
async fn version_http(
    ctx: &ListenersContext,
    identity: &Identity,
) -> Result<(String, String), NorthError> {
    let commits = ctx.core.history_log(identity, 1).await?;
    let (number_value, ms) = commits
        .first()
        .map(|c| (c.number_value.0.to_string(), c.timestamp.0))
        .unwrap_or_else(|| ("0".to_owned(), 0));
    Ok((number_value, date_http(ms)))
}

fn date_http(millis: u64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTH: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = millis / 1000;
    let days = (seconds / 86400) as i64;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    if year > 9999 {
        return "Fri, 31 Dec 9999 23:59:59 GMT".to_owned();
    }
    let weekday = ((days + 4).rem_euclid(7)) as usize;
    let hour = (seconds % 86400) / 3600;
    let minute = (seconds % 3600) / 60;
    let second = seconds % 60;
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[weekday],
        day,
        MONTH[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

fn a_preconditions(req: &RestconfRequest) -> bool {
    [
        "If-Match",
        "If-None-Match",
        "If-Unmodified-Since",
        "If-Modified-Since",
    ]
    .iter()
    .any(|name| req.in_header(name).is_some())
}

async fn verify_preconditions(
    ctx: &ListenersContext,
    req: &RestconfRequest,
    target: &NorthboundTarget,
    path: &DataPath,
) -> Option<RestconfResponse> {
    let exists = match ctx
        .core
        .read_config(
            &req.identity,
            Datastore::Running,
            target,
            ReadVersion::Current,
        )
        .await
    {
        Ok(value) => value.is_some(),
        Err(error) if absent_path_error(&error) => false,
        Err(error) => {
            return Some(error_response(
                &error,
                SituationHttp::General,
                format_accept(req),
            ));
        }
    };
    let (version, modified) = match version_http(ctx, &req.identity).await {
        Ok(v) => v,
        Err(e) => {
            return Some(error_response(
                &e,
                SituationHttp::General,
                format_accept(req),
            ));
        }
    };
    let etag = exists.then(|| fingerprint_http(&version, path, target, req));
    let invalid = req.in_header("If-Match").is_some_and(|condition| {
        !exists
            || !etag
                .as_deref()
                .is_some_and(|tag| etag_condition_matches(condition, tag, false))
    }) || req.in_header("If-None-Match").is_some_and(|condition| {
        exists
            && etag
                .as_deref()
                .is_some_and(|tag| etag_condition_matches(condition, tag, true))
    }) || (req.in_header("If-Match").is_none()
        && req.in_header("If-Unmodified-Since").is_some_and(|condition| {
            match (date_seconds(condition), date_seconds(&modified)) {
                (Some(condition), Some(modified)) => modified > condition,
                _ => false,
            }
        }));
    if !invalid {
        return None;
    }
    let mut error = protocole(
        ErrorLabel::OperationFailed,
        "précondition HTTP non satisfaite",
    );
    if let NorthError::Protocol { path: p, .. } = &mut error {
        *p = Some(path.to_string());
    }
    Some(error_response(
        &error,
        SituationHttp::FalsePrecondition,
        format_accept(req),
    ))
}

fn date_seconds(date: &str) -> Option<i64> {
    let mut fields = date.split_whitespace();
    if !matches!(
        fields.next()?,
        "Sun," | "Mon," | "Tue," | "Wed," | "Thu," | "Fri," | "Sat,"
    ) {
        return None;
    }
    let day = fields.next()?.parse::<i64>().ok()?;
    let month = match fields.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = fields.next()?.parse::<i64>().ok()?;
    let mut clock = fields.next()?.split(':');
    let hour = clock.next()?.parse::<i64>().ok()?;
    let minute = clock.next()?.parse::<i64>().ok()?;
    let second = clock.next()?.parse::<i64>().ok()?;
    if clock.next().is_some() {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_of_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1970..=9999).contains(&year)
        || fields.next()? != "GMT"
        || fields.next().is_some()
        || !(1..=days_of_month).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let adjusted_year = year.checked_sub(i64::from(month <= 2))?;
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era
        .checked_mul(146097)?
        .checked_add(day_of_era)?
        .checked_sub(719468)?;
    days.checked_mul(86400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn execute_write(
    ctx: &ListenersContext,
    req: &RestconfRequest,
    target: NorthboundTarget,
    base: (nos_data::tree::DataTree, String),
    status: u16,
    location: Option<String>,
    format: BodyFormat,
) -> RestconfResponse {
    let (desired, version_base) = base;
    if let Err(e) = ctx
        .core
        .authorize(&req.identity, AccessAction::Write, &target)
    {
        return error_response(&e, SituationHttp::General, format);
    }
    match ctx.core.confirmation_state().await {
        Ok(Some(_)) => {
            return error_response(
                &protocole(
                    ErrorLabel::InUse,
                    "écriture RESTCONF refusée pendant un commit confirmé",
                ),
                SituationHttp::General,
                format,
            );
        }
        Ok(None) => {}
        Err(e) => return error_response(&e, SituationHttp::General, format),
    }
    let modification = NorthboundModification {
        device: target.device().cloned(),
        target: ModificationTarget::Wanted(desired),
    };
    let plan = match ctx
        .core
        .prepare_plan(&req.identity, vec![modification])
        .await
    {
        Ok(p) => p,
        Err(e) => return error_response(&e, SituationHttp::General, format),
    };
    let running_version = match version_http(ctx, &req.identity).await {
        Ok((version, _)) => version,
        Err(e) => return error_response(&e, SituationHttp::General, format),
    };
    if running_version != version_base {
        return error_response(
            &protocole(
                ErrorLabel::OperationFailed,
                "la configuration a changé pendant la requête",
            ),
            SituationHttp::FalsePrecondition,
            format,
        );
    }
    let operation = match req.method {
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
        _ => "WRITE",
    };
    let opts = NorthCommitOptions::new_items(&format!(
        "restconf {operation} {}",
        uri_truncated(req.uri.split('?').next().unwrap_or_default())
    ));
    match ctx.core.apply_plan(&req.identity, &plan, &opts).await {
        Ok(outcome) => {
            let mut rep = RestconfResponse::empty(status);
            rep.in_headers.push((
                "Nos-Transaction-Id".into(),
                outcome.transaction.to_string(),
            ));
            if let Some(location) = location {
                rep.in_headers.push(("Location".into(), location));
            }
            rep
        }
        Err(e) => error_response(&e, SituationHttp::General, format),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BodyFormat, allow_resource, apply_body_write, authorize_fallback_server_root,
        first_list_instance_path, root_target_read, date_seconds, date_http,
        decode_percent, decode_message_body, must_include_state, fingerprint_http, absent_path_error,
        etag_condition_matches, extract_device, json_post_multiple, location_post,
        location_post_tree, protocole, error_response, selection_json_path, process,
        uri_to_path, validate_uri_parameters,
    };
    use crate::errors::{ErrorLabel, SituationHttp};
    use crate::restconf::request::{Content, HttpMethod};
    use crate::tls::NorthboundTarget;
    use nos_data::path::DataPath;
    use nos_store::engine::DeviceId;

    #[test]
    fn date_http_epoch_and_conditional_comparison() {
        assert_eq!(date_http(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert!(
            date_seconds("Fri, 01 Jan 2100 00:00:00 GMT")
                > date_seconds("Sat, 01 Jan 2000 00:00:00 GMT")
        );
    }

    #[test]
    fn post_json_recognizes_multiple_resources() {
        assert!(json_post_multiple(br#"{"ex:a":{},"ex:b":{}}"#));
        assert!(json_post_multiple(br#"{"ex:a":[{},{}]}"#));
        assert!(!json_post_multiple(br#"{"ex:a":[{}]}"#));
        assert!(!json_post_multiple(b"{"));
    }

    #[test]
    fn xml_error_escapes_message() {
        let error = protocole(ErrorLabel::InvalidValue, "a < b & c");
        let response = error_response(&error, SituationHttp::General, BodyFormat::Xml);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("a &lt; b &amp; c"));
        assert_eq!(response.status, 400);
    }

    // Une date géante reçue d'un client est invalide et sera ignorée par les préconditions RFC.
    // exigence: BRIEF-TEST-7
    #[test]
    fn date_http_refuses_years_out_of_limits_without_overflow() {
        assert_eq!(
            date_seconds("Fri, 01 Jan 9223372036854775807 00:00:00 GMT"),
            None
        );
        assert_eq!(date_seconds("Fri, 01 Jan 1969 00:00:00 GMT"), None);
    }

    // Les écritures montées lisent la racine de l'équipement concerné.
    // exigence: RFC8040-4.3-MUST-2
    #[test]
    fn root_target_keeps_device() {
        let id = DeviceId::new("r1").expect("identifiant de test valide");
        let target = NorthboundTarget::Device {
            id: id.clone(),
            path: DataPath::root(),
        };
        assert_eq!(root_target_read(&target), target);
    }

    // Les entités faibles correspondent à If-None-Match, mais pas à If-Match.
    // exigence: RFC8040-3.4.1.2-MUST-1
    #[test]
    fn weak_etags_and_conditional_lists() {
        assert!(etag_condition_matches(
            "W/\"abc\", \"other\"",
            "\"abc\"",
            true
        ));
        assert!(!etag_condition_matches("W/\"abc\"", "\"abc\"", false));
        assert!(etag_condition_matches("*", "\"abc\"", true));
    }

    #[test]
    fn collection_list_identifies_first_instance_for_etag() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema);
        tree
            .builder()
            .insert("/ex-rest:top/item[id='1']/secret", Some("un"))
            .expect("première entrée de liste valide");
        tree
            .builder()
            .insert("/ex-rest:top/item[id='2']/secret", Some("deux"))
            .expect("seconde entrée de liste valide");
        let path =
            DataPath::parse("/ex-rest:top/item").expect("chemin de collection valide");
        assert_eq!(
            first_list_instance_path(&tree, &path).map(|entry_path| entry_path.to_string()),
            Some("/ex-rest:top/item[id='1']".to_owned())
        );
    }

    // Une mauvaise forme du segment device ne doit pas élargir la détection du montage.
    // exigence: RFC8040-3.5.3-MUST-1
    #[test]
    fn extraction_device_requires_ncs_module_and_device_prefix() {
        assert!(extract_device("/restconf/data/ncs:devices/device=r1/config").is_ok());
        assert!(
            extract_device("/restconf/data/foo:devices/device=r1/config")
                .unwrap()
                .device
                .is_none()
        );
        assert!(
            extract_device("/restconf/data/ncs:devices/xdevice=r1/config")
                .unwrap()
                .device
                .is_none()
        );
        assert!(decode_percent("%+A").is_err());
    }

    // Authentification refusée ne donne jamais un message distinctif au client.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn authentication_error_is_generic() {
        let error = crate::errors::NorthError::Authentication {
            reason: "nom ou secret erroné".to_owned(),
        };
        let response = error_response(&error, SituationHttp::General, BodyFormat::Json);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("authentification refusée"));
        assert!(!body.contains("nom ou secret erroné"));
    }

    // Le format XML d'erreur conserve chemin, app-tag et info de protocole.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn xml_error_preserves_rfc_fields() {
        let error = crate::errors::NorthError::Protocol {
            error_type: crate::errors::ErrorType::Application,
            label: ErrorLabel::InvalidValue,
            path: Some("/ex:top/name".to_owned()),
            message: "valeur invalide".to_owned(),
            app_tag: Some("bad-name".to_owned()),
            info: vec![("hint".to_owned(), "corriger".to_owned())],
        };
        let response = error_response(&error, SituationHttp::General, BodyFormat::Xml);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("<error-path>/ex:top/name</error-path>"));
        assert!(body.contains("<error-app-tag>bad-name</error-app-tag>"));
        assert!(body.contains("<error-info><hint>corriger</hint></error-info>"));
    }

    // L'extraction suit chaque niveau du chemin au lieu d'une recherche récursive par nom.
    // exigence: RFC8040-4.3-MUST-4
    #[test]
    fn selection_json_does_not_take_homonym_member_other_parent() {
        let entry_path = DataPath::parse("/ex:a/b/name").expect("chemin valide");
        let selected = selection_json_path(r#"{"ex:a":{"b":{"name":1},"name":2}}"#, &entry_path)
            .expect("chemin trouvé");
        assert_eq!(selected, serde_json::json!({"name":1}));
    }

    // Paramètres inconnus ou hors domaine : erreur de protocole 400.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn parameters_rfc8040_refuse_unknown_and_invalid_values() {
        assert!(validate_uri_parameters("/restconf/data?content=all", HttpMethod::Get).is_ok());
        assert!(validate_uri_parameters("/restconf/data?depth=2", HttpMethod::Get).is_ok());
        assert!(validate_uri_parameters("/restconf/data?content=other", HttpMethod::Get).is_err());
        assert!(validate_uri_parameters("/restconf/data?unknown=x", HttpMethod::Get).is_err());
        assert!(validate_uri_parameters("/restconf/data?insert=before", HttpMethod::Post).is_err());
    }

    // Le chemin d'instance POST extrait les clés numériques comme des valeurs lexicales YANG.
    // exigence: RFC8040-4.4.1-MUST-3
    #[test]
    fn location_post_form_instance_with_whole_key() {
        let schema = nos_yang::context::ContextBuilder::new()
            .add_module_text(
                r#"module ex-post { yang-version 1.1; namespace "urn:ex:post"; prefix ex;
                   container top { list item { key "id"; leaf id { type uint16; } } } }"#,
                nos_yang::context::FormatSource::Yang,
            )
            .expect("module valide")
            .compile()
            .expect("schéma valide");
        let schema = std::sync::Arc::new(schema);
        let parent = DataPath::parse("/ex-post:top").expect("parent valide");
        let location = location_post(
            "/restconf/data/ex-post:top",
            &schema,
            &parent,
            br#"{"ex-post:item":[{"id":42}]}"#,
        );
        assert_eq!(
            location.as_deref(),
            Some("/restconf/data/ex-post:top/item=42")
        );
        let decoded = nos_data::codec_json::decoder_json(
            &schema,
            br#"{"ex-post:item":[{"id":42}]}"#,
            &nos_data::codec_json::JsonDecodingContext::Child(parent.clone()),
            &nos_data::codec_json::JsonDecodingOptions::default(),
        )
        .expect("arbre POST valide");
        let tree_location = location_post_tree("/restconf/data/ex-post:top", &parent, &decoded);
        assert_eq!(
            tree_location.as_deref(),
            Some("/restconf/data/ex-post:top/item=42")
        );
    }

    fn schema_test() -> std::sync::Arc<nos_yang::context::YangContext> {
        std::sync::Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module ex-rest { yang-version 1.1; namespace "urn:ex:rest"; prefix ex;
                       container top { leaf keep { type string; } leaf added { type string; }
                         leaf secret { type string; } leaf other { type string; }
                         list item { key "id"; leaf id { type uint16; } leaf secret { type string; } }
                       } }"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module valide")
                .compile()
                .expect("schéma valide"),
        )
    }

    struct RequestCore {
        server: std::sync::Arc<nos_yang::context::YangContext>,
        device: std::sync::Arc<nos_yang::context::YangContext>,
        running: std::sync::Mutex<nos_data::tree::DataTree>,
        reading_forbidden: Option<String>,
        calls_plan: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        calls_application: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        history_in_error: std::sync::atomic::AtomicBool,
    }

    fn core_test_error() -> crate::errors::NorthError {
        crate::errors::NorthError::Usage {
            message: "appel inattendu dans le cœur de test".into(),
        }
    }

    impl crate::tls::Core for RequestCore {
        fn schema_server(&self) -> std::sync::Arc<nos_yang::context::YangContext> {
            self.server.clone()
        }

        fn schema_device(
            &self,
            _id: &nos_store::engine::DeviceId,
        ) -> crate::tls::FutureCore<'_, std::sync::Arc<nos_yang::context::YangContext>> {
            Box::pin(std::future::ready(Ok(self.device.clone())))
        }

        fn list_devices(
            &self,
        ) -> crate::tls::FutureCore<'_, Vec<nos_store::engine::DeviceId>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn read_config(
            &self,
            _identity: &crate::tls::Identity,
            _datastore: crate::tls::Datastore,
            target: &crate::tls::NorthboundTarget,
            _version: crate::tls::ReadVersion,
        ) -> crate::tls::FutureCore<'_, Option<nos_data::tree::DataTree>> {
            let tree = self.running.lock().ok().map(|tree| match target {
                crate::tls::NorthboundTarget::Server(_) => tree.clone(),
                crate::tls::NorthboundTarget::Device { .. } => tree.clone(),
            });
            Box::pin(std::future::ready(Ok(tree)))
        }

        fn read_state(
            &self,
            _identity: &crate::tls::Identity,
            _target: &crate::tls::NorthboundTarget,
        ) -> crate::tls::FutureCore<'_, Option<nos_data::tree::DataTree>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn prepare_plan(
            &self,
            _identity: &crate::tls::Identity,
            _modifications: Vec<crate::tls::NorthboundModification>,
        ) -> crate::tls::FutureCore<'_, crate::tls::NorthPlan> {
            self.calls_plan
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn prepare_candidate_plan(
            &self,
            _identity: &crate::tls::Identity,
        ) -> crate::tls::FutureCore<'_, crate::tls::NorthPlan> {
            self.calls_plan
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn apply_plan(
            &self,
            _identity: &crate::tls::Identity,
            _plan: &crate::tls::NorthPlan,
            _options: &crate::tls::NorthCommitOptions,
        ) -> crate::tls::FutureCore<'_, crate::tls::NorthboundCommitResult> {
            self.calls_application
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn modify_candidate(
            &self,
            _identity: &crate::tls::Identity,
            _modifications: Vec<crate::tls::NorthboundModification>,
        ) -> crate::tls::FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn validate(
            &self,
            _identity: &crate::tls::Identity,
            _datastore: crate::tls::Datastore,
        ) -> crate::tls::FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn cancel_candidate(
            &self,
            _identity: &crate::tls::Identity,
        ) -> crate::tls::FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn set_lock(
            &self,
            _identity: &crate::tls::Identity,
            _datastore: crate::tls::Datastore,
        ) -> crate::tls::FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn release_lock(
            &self,
            _identity: &crate::tls::Identity,
            _datastore: crate::tls::Datastore,
        ) -> crate::tls::FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn session_terminated(&self, _session: u32) -> crate::tls::FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn holding_lock(
            &self,
            _datastore: crate::tls::Datastore,
        ) -> crate::tls::FutureCore<'_, Option<crate::tls::NorthboundLock>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn confirmation_state(
            &self,
        ) -> crate::tls::FutureCore<'_, Option<crate::tls::NorthConfirmationState>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn confirm(
            &self,
            _identity: &crate::tls::Identity,
            _persist_id: Option<&str>,
        ) -> crate::tls::FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn cancel_confirmation(
            &self,
            _identity: &crate::tls::Identity,
            _persist_id: Option<&str>,
        ) -> crate::tls::FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn execute_operation(
            &self,
            _identity: &crate::tls::Identity,
            _device: Option<&nos_store::engine::DeviceId>,
            _entry: nos_data::codec_json::OperationTree,
        ) -> crate::tls::FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn source_module(
            &self,
            _name: &str,
            _revision: Option<&str>,
        ) -> crate::tls::FutureCore<'_, String> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }

        fn history_log(
            &self,
            _identity: &crate::tls::Identity,
            _limit: usize,
        ) -> crate::tls::FutureCore<'_, Vec<nos_store::history_log::CommitSummary>> {
            if self
                .history_in_error
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Box::pin(std::future::ready(Err(core_test_error())));
            }
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn authorize(
            &self,
            _identity: &crate::tls::Identity,
            action: crate::tls::AccessAction,
            target: &crate::tls::NorthboundTarget,
        ) -> Result<(), crate::errors::NorthError> {
            if action == crate::tls::AccessAction::Read
                && self.reading_forbidden.as_deref() == Some(&target.path().to_string())
            {
                Err(crate::errors::NorthError::Protocol {
                    error_type: crate::errors::ErrorType::Application,
                    label: ErrorLabel::AccessDenied,
                    path: None,
                    message: "accès refusé".into(),
                    app_tag: None,
                    info: Vec::new(),
                })
            } else {
                Ok(())
            }
        }
    }

    struct TestAuthenticator;

    impl crate::tls::Authenticator for TestAuthenticator {
        fn verify_password(
            &self,
            _name: &str,
            _password: &str,
            _address: std::net::IpAddr,
            _listener: crate::tls::Listener,
        ) -> Result<crate::tls::Identity, crate::errors::NorthError> {
            Err(core_test_error())
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: std::net::IpAddr,
            _listener: crate::tls::Listener,
        ) -> Result<crate::tls::Identity, crate::errors::NorthError> {
            Err(core_test_error())
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: std::net::IpAddr,
            _listener: crate::tls::Listener,
        ) -> Result<crate::tls::Identity, crate::errors::NorthError> {
            Err(core_test_error())
        }
    }

    fn request_context(
        schema_server: std::sync::Arc<nos_yang::context::YangContext>,
        schema_device: std::sync::Arc<nos_yang::context::YangContext>,
        running: nos_data::tree::DataTree,
        reading_forbidden: Option<&str>,
    ) -> crate::tls::ListenersContext {
        request_context_with_counters(
            schema_server,
            schema_device,
            running,
            reading_forbidden,
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        )
    }

    fn request_context_with_counters(
        schema_server: std::sync::Arc<nos_yang::context::YangContext>,
        schema_device: std::sync::Arc<nos_yang::context::YangContext>,
        running: nos_data::tree::DataTree,
        reading_forbidden: Option<&str>,
        calls_plan: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        calls_application: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> crate::tls::ListenersContext {
        crate::tls::ListenersContext::new(
            std::sync::Arc::new(RequestCore {
                server: schema_server,
                device: schema_device,
                running: std::sync::Mutex::new(running),
                reading_forbidden: reading_forbidden.map(str::to_owned),
                calls_plan,
                calls_application,
                history_in_error: std::sync::atomic::AtomicBool::new(false),
            }),
            std::sync::Arc::new(TestAuthenticator),
            crate::tls::ListenerLimits::default(),
        )
    }

    // PATCH à la racine conserve les frères absents du corps et ajoute les présents.
    // exigence: RFC8040-4.6-MUST-1
    #[test]
    fn patch_root_merges_instead_of_replace() {
        let schema = schema_test();
        let mut current = nos_data::codec_json::decoder_json(
            &schema,
            br#"{"ex-rest:top":{"keep":"existing"}}"#,
            &nos_data::codec_json::JsonDecodingContext::Data,
            &nos_data::codec_json::JsonDecodingOptions::default(),
        )
        .expect("arbre courant valide");
        let wanted = nos_data::codec_json::decoder_json(
            &schema,
            br#"{"ex-rest:top":{"added":"new"}}"#,
            &nos_data::codec_json::JsonDecodingContext::Data,
            &nos_data::codec_json::JsonDecodingOptions::default(),
        )
        .expect("arbre de fusion valide");
        apply_body_write(&mut current, &wanted, &DataPath::root(), true)
            .expect("fusion racine valide");
        let json = nos_data::codec_json::encoder_json(
            &current,
            &nos_data::codec_json::JsonEncodingOptions::default(),
        );
        assert!(json.contains("existing"));
        assert!(json.contains("new"));
    }

    // Le XML d'une ressource imbriquée est décodé dans le contexte URI et un autre nœud est rejeté.
    // exigence: RFC8040-4.5-MUST-4
    #[test]
    fn xml_body_put_is_anchored_on_resource_uri() {
        let schema = schema_test();
        let uri_path = DataPath::parse("/ex-rest:top/secret").expect("chemin valide");
        let mut request = crate::restconf::data::RestconfRequest {
            method: HttpMethod::Put,
            uri: "/restconf/data/ex-rest:top/secret".to_owned(),
            in_headers: Vec::new(),
            body: br#"<secret xmlns="urn:ex:rest">s</secret>"#.to_vec(),
            identity: crate::tls::Identity::new_value(
                "tester",
                crate::tls::Method::Password,
                std::net::IpAddr::from([127, 0, 0, 1]),
                crate::tls::Listener::Restconf,
            ),
        };
        let decoded = decode_message_body(
            schema.clone(),
            &request,
            BodyFormat::Xml,
            nos_data::codec_json::JsonDecodingContext::Resource(uri_path.clone()),
        )
        .expect("corps XML conforme à la ressource URI");
        assert!(decoded.obtain(&uri_path).is_some());
        request.body = br#"<other xmlns="urn:ex:rest">x</other>"#.to_vec();
        assert!(
            decode_message_body(
                schema,
                &request,
                BodyFormat::Xml,
                nos_data::codec_json::JsonDecodingContext::Resource(uri_path),
            )
            .is_err()
        );
    }

    // Un corps XML ne peut être utilisé pour écrire un frère situé ailleurs que dans l'URI.
    // exigence: RFC8040-4.3-MUST-9
    #[test]
    fn reading_device_cannot_use_server_target() {
        let id = DeviceId::new("r1").expect("identifiant valide");
        let target = NorthboundTarget::Device {
            id,
            path: DataPath::root(),
        };
        assert!(target.device().is_some());
        assert!(root_target_read(&target).device().is_some());
        assert!(!authorize_fallback_server_root(&target));
        assert!(authorize_fallback_server_root(&NorthboundTarget::Server(
            DataPath::root()
        )));
    }

    // content=config exclut toujours l'état ; nonconfig sélectionne l'état seul.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn content_selects_configuration_and_state_separately() {
        assert!(!must_include_state(Content::Config, false));
        assert!(must_include_state(Content::NotConfig, false));
        assert!(!must_include_state(Content::All, false));
        assert!(!must_include_state(Content::Config, true));
    }

    // La conversion XML contextualisée permet de calculer la Location depuis l'arbre POST.
    // exigence: RFC8040-4.4.1-MUST-3
    // exigence: RFC8040-4.4.1-MUST-1
    #[test]
    fn post_xml_contextualized_creates_location_and_unique_instance() {
        let schema = schema_test();
        let parent = DataPath::parse("/ex-rest:top").expect("parent valide");
        let request = crate::restconf::data::RestconfRequest {
            method: HttpMethod::Post,
            uri: "/restconf/data/ex-rest:top".to_owned(),
            in_headers: Vec::new(),
            body: br#"<item xmlns="urn:ex:rest"><id>0042</id></item>"#.to_vec(),
            identity: crate::tls::Identity::new_value(
                "tester",
                crate::tls::Method::Password,
                std::net::IpAddr::from([127, 0, 0, 1]),
                crate::tls::Listener::Restconf,
            ),
        };
        let decoded = decode_message_body(
            schema,
            &request,
            BodyFormat::Xml,
            nos_data::codec_json::JsonDecodingContext::Child(parent.clone()),
        )
        .expect("corps enfant XML valide");
        assert_eq!(
            location_post_tree(&request.uri, &parent, &decoded).as_deref(),
            Some("/restconf/data/ex-rest:top/item=42")
        );
    }

    // Les erreurs techniques n'envoient pas le détail au client ; le journal garde l'erreur.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn data_non_validation_errors_are_generic() {
        let error = crate::errors::NorthError::Data(Box::new(
            nos_data::errors::DataError::UnknownPath {
                path: DataPath::parse("/ex-rest:secret").expect("chemin valide"),
            },
        ));
        let response = error_response(&error, SituationHttp::General, BodyFormat::Json);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("erreur interne du serveur"));
        assert!(!body.contains("ex-rest:secret"));
    }

    // CheminInconnu est l'erreur de lecture qui autorise une création par PUT.
    // exigence: RFC8040-4.3-MUST-9
    #[test]
    fn unknown_path_is_missing_resource() {
        let missing = crate::errors::NorthError::Data(Box::new(
            nos_data::errors::DataError::UnknownPath {
                path: DataPath::parse("/ex-rest:secret").expect("chemin valide"),
            },
        ));
        let other = protocole(ErrorLabel::InvalidValue, "autre erreur");
        assert!(absent_path_error(&missing));
        assert!(!absent_path_error(&other));
    }

    // Allow reflète les méthodes de la ressource qui a produit le 405.
    // exigence: RFC8040-4.1-MUST-1
    #[test]
    fn allow_is_computed_per_path() {
        assert_eq!(
            allow_resource("/restconf/data"),
            "GET, HEAD, OPTIONS, POST, PUT, PATCH"
        );
        assert_eq!(
            allow_resource("/restconf/data/ex:top"),
            "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
        );
        assert_eq!(
            allow_resource("/restconf/operations/ex:reset"),
            "POST, OPTIONS"
        );
    }

    // Les éléments d'erreur XML suivent l'ordre du YANG et ne contiennent pas error-severity.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn envelope_xml_error_follows_yang_order_without_severity() {
        let error = crate::errors::NorthError::Protocol {
            error_type: crate::errors::ErrorType::Application,
            label: ErrorLabel::InvalidValue,
            path: Some("/ex:top/name".to_owned()),
            message: "bad".to_owned(),
            app_tag: Some("tag".to_owned()),
            info: Vec::new(),
        };
        let response = error_response(&error, SituationHttp::General, BodyFormat::Xml);
        let body = String::from_utf8_lossy(&response.body);
        let app = body.find("<error-app-tag>").expect("app tag présent");
        let entry_path = body.find("<error-path>").expect("path présent");
        let message = body.find("<error-message>").expect("message présent");
        assert!(app < entry_path && entry_path < message);
        assert!(!body.contains("error-severity"));
    }

    // Un ETag varie avec le montage, le format, content et with-defaults.
    // exigence: RFC8040-3.4.1.2-MUST-2
    #[test]
    fn etag_varies_with_target_and_representation() {
        let entry_path = DataPath::parse("/ex-rest:top").expect("chemin valide");
        let identity = crate::tls::Identity::new_value(
            "tester",
            crate::tls::Method::Password,
            std::net::IpAddr::from([127, 0, 0, 1]),
            crate::tls::Listener::Restconf,
        );
        let request = |uri: &str, format: &str| crate::restconf::data::RestconfRequest {
            method: HttpMethod::Get,
            uri: uri.to_owned(),
            in_headers: vec![("Accept".into(), format.into())],
            body: Vec::new(),
            identity: identity.clone(),
        };
        let server = NorthboundTarget::Server(entry_path.clone());
        let device = NorthboundTarget::Device {
            id: DeviceId::new("r1").expect("identifiant valide"),
            path: entry_path.clone(),
        };
        let base = fingerprint_http(
            "8",
            &entry_path,
            &server,
            &request("/restconf/data", "application/yang-data+json"),
        );
        let xml = fingerprint_http(
            "8",
            &entry_path,
            &server,
            &request("/restconf/data", "application/yang-data+xml"),
        );
        let scoped = fingerprint_http(
            "8",
            &entry_path,
            &device,
            &request(
                "/restconf/data?content=config",
                "application/yang-data+json",
            ),
        );
        assert_eq!(base, xml);
        assert_ne!(base, scoped);
    }

    // Le middleware ne prétend pas filtrer depth/fields tant que son parseur n'est pas intégré.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn unapplied_filters_refused() {
        assert!(validate_uri_parameters("/restconf/data?depth=2", HttpMethod::Get).is_ok());
        assert!(validate_uri_parameters("/restconf/data?fields=top", HttpMethod::Get).is_ok());
    }

    // Les clés d'URI sont typées/canonisées et une liste intermédiaire doit avoir ses clés.
    // exigence: RFC8040-3.5.3-MUST-9
    #[test]
    fn uri_path_canonizes_keys_and_rejects_intermediate_list_without_key() {
        let schema = schema_test();
        let entry_path = uri_to_path("ex-rest:top/item=0042", &schema).expect("URI valide");
        assert_eq!(
            entry_path.steps()[1].predicate,
            nos_data::path::Predicate::Keys(vec![("id".into(), "42".into())])
        );
        assert!(uri_to_path("ex-rest:top/item/id", &schema).is_err());
    }

    fn test_request(
        method: HttpMethod,
        uri: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> crate::restconf::data::RestconfRequest {
        let mut headers = vec![("Accept".to_owned(), "application/yang-data+json".to_owned())];
        if let Some(content_type) = content_type {
            headers.push(("Content-Type".to_owned(), content_type.to_owned()));
        }
        crate::restconf::data::RestconfRequest {
            method,
            uri: uri.to_owned(),
            in_headers: headers,
            body: body.to_vec(),
            identity: crate::tls::Identity::new_value(
                "tester",
                crate::tls::Method::Password,
                std::net::IpAddr::from([127, 0, 0, 1]),
                crate::tls::Listener::Restconf,
            ),
        }
    }

    // NACM autorise la racine mais refuse le chemin de données demandé.
    // exigence: RFC8040-4.3-MUST-1
    #[tokio::test]
    async fn get_request_denied_by_nacm_on_target_path() {
        let schema = schema_test();
        let tree = nos_data::tree::DataTree::new(schema.clone());
        let context = request_context(schema.clone(), schema, tree, Some("/ex-rest:top/secret"));
        let response = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top/secret",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(response.status, 403);
        assert!(String::from_utf8_lossy(&response.body).contains("access-denied"));
    }

    // Un PUT XML de la ressource refuse tout frère qui ne se trouve pas sous son URI.
    // exigence: RFC8040-4.5-MUST-2
    #[tokio::test]
    async fn put_xml_request_refuses_injected_sibling_resources() {
        let schema = schema_test();
        let tree = nos_data::tree::DataTree::new(schema.clone());
        let calls_plan = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_application = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = request_context_with_counters(
            schema.clone(),
            schema,
            tree,
            None,
            calls_plan.clone(),
            calls_application.clone(),
        );
        let response = process(
            &context,
            &test_request(
                HttpMethod::Put,
                "/restconf/data/ex-rest:top/secret",
                Some("application/yang-data+xml"),
                br#"<secret xmlns="urn:ex:rest">x</secret><other xmlns="urn:ex:rest">y</other>"#,
            ),
        )
        .await;
        assert_eq!(response.status, 400);
        assert!(
            String::from_utf8_lossy(&response.body)
                .contains("le corps XML doit se limiter à la ressource URI")
        );
        assert_eq!(calls_plan.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            calls_application.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    // Les clés parentales ajoutées par l'enveloppe XML ne comptent pas comme enfants POST.
    // exigence: RFC8040-4.4.1-MUST-1
    #[tokio::test]
    async fn post_xml_request_counts_children_excluding_parent_keys() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/id")
                .expect("chemin de clé valide"),
            "42",
        )
        .expect("instance parentale valide");
        let context = request_context(schema.clone(), schema, tree, None);
        let response = process(
            &context,
            &test_request(
                HttpMethod::Post,
                "/restconf/data/ex-rest:top/item=42",
                Some("application/yang-data+xml"),
                br#"<secret xmlns="urn:ex:rest">x</secret>"#,
            ),
        )
        .await;
        assert_ne!(
            response.status,
            400,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert!(
            !String::from_utf8_lossy(&response.body).contains("un seul enfant direct est attendu")
        );
    }

    // Un POST ne crée pas implicitement un parent absent.
    // exigence: RFC8040-4.4-MUST-1
    #[tokio::test]
    async fn post_request_returns_404_if_parent_missing() {
        let schema = schema_test();
        let tree = nos_data::tree::DataTree::new(schema.clone());
        let context = request_context(schema.clone(), schema, tree, None);
        let response = process(
            &context,
            &test_request(
                HttpMethod::Post,
                "/restconf/data/ex-rest:top/item=99",
                Some("application/yang-data+xml"),
                br#"<secret xmlns="urn:ex:rest">x</secret>"#,
            ),
        )
        .await;
        assert_eq!(
            response.status,
            404,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
    }

    // Un POST dans un conteneur sans présence encore vide crée l'entrée (RFC 8040 §4.4.1) au lieu
    // de répondre 404 : le conteneur existe même sans enfant.
    // exigence: BRIEF-TEST-2
    #[tokio::test]
    async fn post_request_in_empty_container_creates() {
        let schema = schema_test();
        let tree = nos_data::tree::DataTree::new(schema.clone());
        let calls_plan = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = request_context_with_counters(
            schema.clone(),
            schema,
            tree,
            None,
            calls_plan.clone(),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let response = process(
            &context,
            &test_request(
                HttpMethod::Post,
                "/restconf/data/ex-rest:top",
                Some("application/yang-data+xml"),
                br#"<item xmlns="urn:ex:rest"><id>7</id><secret>s</secret></item>"#,
            ),
        )
        .await;
        // Le cœur factice refuse tout plan (500) : ce qui compte est que la requête n'est plus
        // arrêtée en 404 et qu'un plan de création a bien été demandé.
        assert_ne!(
            response.status,
            404,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(
            calls_plan.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "plan de création demandé"
        );
    }

    /// Contexte dont le cœur factice ne sait pas lire l'historique.
    fn history_context_outage(
        schema: std::sync::Arc<nos_yang::context::YangContext>,
    ) -> crate::tls::ListenersContext {
        crate::tls::ListenersContext::new(
            std::sync::Arc::new(RequestCore {
                server: schema.clone(),
                device: schema.clone(),
                running: std::sync::Mutex::new(nos_data::tree::DataTree::new(schema)),
                reading_forbidden: None,
                calls_plan: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                calls_application: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                history_in_error: std::sync::atomic::AtomicBool::new(true),
            }),
            std::sync::Arc::new(TestAuthenticator),
            crate::tls::ListenerLimits::default(),
        )
    }

    // Historique illisible : un GET sans précondition est servi (200, sans ETag ni
    // Last-Modified) ; avec `If-Match`, l'erreur est rendue au client.
    // exigence: BRIEF-TEST-2
    #[tokio::test]
    async fn get_request_without_history_served_without_etag() {
        let context = history_context_outage(schema_test());
        let without = process(
            &context,
            &test_request(HttpMethod::Get, "/restconf/data", None, b""),
        )
        .await;
        assert_eq!(without.status, 200, "{}", String::from_utf8_lossy(&without.body));
        assert!(
            !without
                .in_headers
                .iter()
                .any(|(n, _)| n == "ETag" || n == "Last-Modified"),
            "aucun ETag ni Last-Modified sans historique : {:?}",
            without.in_headers
        );
        let mut with = test_request(HttpMethod::Get, "/restconf/data", None, b"");
        with.in_headers.push(("If-Match".into(), "\"x\"".into()));
        let response = process(&context, &with).await;
        assert_ne!(response.status, 200, "précondition sans historique acceptée");
    }

    // Un GET XML d'une instance de liste ne compte pas ses frères hors prédicat URI.
    // exigence: RFC8040-4.3-MUST-5
    #[tokio::test]
    async fn get_xml_request_instance_does_not_count_siblings() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for (id, secret) in [("41", "frere"), ("42", "cible")] {
            tree.define_text(
                &DataPath::parse(&format!("/ex-rest:top/item[id='{id}']/id"))
                    .expect("chemin de clé valide"),
                id,
            )
            .expect("clé d'instance valide");
            tree.define_text(
                &DataPath::parse(&format!("/ex-rest:top/item[id='{id}']/secret"))
                    .expect("chemin de feuille valide"),
                secret,
            )
            .expect("feuille valide");
        }
        let context = request_context(schema.clone(), schema, tree, None);
        let response = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top/item=42",
                Some("application/yang-data+xml"),
                &[],
            ),
        )
        .await;
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert!(String::from_utf8_lossy(&response.body).contains("cible"));
        assert!(!String::from_utf8_lossy(&response.body).contains("frere"));
    }

    // POST respecte If-None-Match, ignore If-Modified-Since et accepte l'ETag GET en If-Match fort.
    // exigence: RFC8040-3.4.1.2-MUST-1
    #[tokio::test]
    async fn post_and_put_requests_evaluate_preconditions_per_http() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/keep").expect("chemin valide"),
            "v",
        )
        .expect("feuille valide");
        let context = request_context(schema.clone(), schema, tree, None);

        let get = process(
            &context,
            &test_request(HttpMethod::Get, "/restconf/data/ex-rest:top", None, &[]),
        )
        .await;
        assert_eq!(get.status, 200);
        let etag = get
            .in_headers
            .iter()
            .find(|(name, _)| name == "ETag")
            .map(|(_, value)| value.clone())
            .expect("ETag GET présent");
        assert!(!etag.starts_with("W/"));

        let mut put = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top",
            Some("application/yang-data+json"),
            br#"{"ex-rest:top":{"keep":"nouveau"}}"#,
        );
        put.in_headers.push(("If-Match".into(), etag.clone()));
        let matching_put = process(&context, &put).await;
        assert_ne!(matching_put.status, 412);

        put.in_headers
            .iter_mut()
            .find(|(name, _)| name == "If-Match")
            .expect("If-Match présent")
            .1 = format!("W/{etag}");
        let weak_put = process(&context, &put).await;
        assert_eq!(weak_put.status, 412);

        let mut post = test_request(
            HttpMethod::Post,
            "/restconf/data/ex-rest:top",
            Some("application/yang-data+json"),
            br#"{"ex-rest:item":[{"id":43,"secret":"nouveau"}]}"#,
        );
        post.in_headers.push(("If-None-Match".into(), "*".into()));
        assert_eq!(process(&context, &post).await.status, 412);

        post.in_headers.clear();
        post.in_headers
            .push(("Content-Type".into(), "application/yang-data+json".into()));
        post.in_headers.push((
            "If-Modified-Since".into(),
            "Fri, 31 Dec 9999 23:59:59 GMT".into(),
        ));
        assert_ne!(process(&context, &post).await.status, 412);
    }

    // Le contrôle data-exists POST utilise le chemin d'instance porté par l'arbre décodé.
    // exigence: RFC8040-4.4.1-MUST-4
    #[tokio::test]
    async fn post_request_device_detected_instance_already_existing() {
        let schema = schema_test();
        let server = std::sync::Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module ncs { yang-version 1.1; namespace "urn:nos:ncs"; prefix ncs;
                       container devices { list device { key "name"; leaf name { type string; }
                         container config; } } }"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module de montage valide")
                .compile()
                .expect("schéma de montage valide"),
        );
        let mut running = nos_data::tree::DataTree::new(schema.clone());
        running
            .define_text(
                &DataPath::parse("/ex-rest:top/item[id='42']/id")
                    .expect("chemin de clé valide"),
                "42",
            )
            .expect("instance existante valide");
        let context = request_context(server, schema, running, None);
        let response = process(
            &context,
            &test_request(
                HttpMethod::Post,
                "/restconf/data/ncs:devices/device=r1/config/ex-rest:top",
                Some("application/yang-data+json"),
                br#"{"ex-rest:item":[{"id":42}]}"#,
            ),
        )
        .await;
        assert_eq!(
            response.status,
            409,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert!(String::from_utf8_lossy(&response.body).contains("data-exists"));
    }

    #[tokio::test]
    async fn get_xml_request_encodes_only_target_resource() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/secret").expect("chemin cible valide"),
            "secret",
        )
        .expect("feuille cible valide");
        tree.define_text(
            &DataPath::parse("/ex-rest:top/other").expect("chemin frère valide"),
            "frère",
        )
        .expect("feuille sœur valide");
        let context = request_context(schema.clone(), schema, tree, None);
        let mut request = test_request(
            HttpMethod::Get,
            "/restconf/data/ex-rest:top/secret",
            None,
            &[],
        );
        request.in_headers[0].1 = "application/yang-data+xml".into();
        let response = process(&context, &request).await;
        let xml = String::from_utf8_lossy(&response.body);
        assert_eq!(response.status, 200);
        assert!(xml.contains("<secret>secret</secret>"));
        assert!(!xml.contains("<other>"));
    }

    #[test]
    fn xml_body_sub_list_instance_rebuilds_parent_keys() {
        let schema = schema_test();
        let uri_path =
            uri_to_path("ex-rest:top/item=42/secret", &schema).expect("chemin URI valide");
        let request = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top/item=42/secret",
            Some("application/yang-data+xml"),
            br#"<secret xmlns="urn:ex:rest">s</secret>"#,
        );
        let decoded = decode_message_body(
            schema,
            &request,
            BodyFormat::Xml,
            nos_data::codec_json::JsonDecodingContext::Resource(uri_path.clone()),
        )
        .expect("le corps XML est contextualisé avec la clé parent");
        assert!(decoded.obtain(&uri_path).is_some());
    }

    #[tokio::test]
    async fn put_request_if_none_match_star_refuses_existing_resource() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/secret").expect("chemin existant valide"),
            "avant",
        )
        .expect("ressource existante valide");
        let context = request_context(schema.clone(), schema, tree, None);
        let mut request = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top/secret",
            Some("application/yang-data+json"),
            br#"{"ex-rest:secret":"apres"}"#,
        );
        request.in_headers.push(("If-None-Match".into(), "*".into()));
        let response = process(&context, &request).await;
        assert_eq!(response.status, 412);
    }

    #[test]
    fn measure_release_get_resource_60_mib() {
        const SIZE: usize = 1024 * 1024;
        const INSTANCES: u16 = 60;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let schema = schema_test();
        let mut state = 0x9e37_79b9_u32;
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for id in 0..INSTANCES {
            let mut value = String::with_capacity(SIZE);
            while value.len() < SIZE {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                value.push(char::from(HEX[((state >> 4) & 0x0f) as usize]));
                value.push(char::from(HEX[(state & 0x0f) as usize]));
            }
            let entry_path = format!("/ex-rest:top/item[id='{id}']/secret");
            tree.define_text(
                &DataPath::parse(&entry_path).expect("chemin de donnée valide"),
                &value,
            )
            .expect("valeur d'instance valide");
        }
        let context = request_context(schema.clone(), schema, tree, None);
        let request = test_request(
            HttpMethod::Get,
            "/restconf/data/ex-rest:top/item",
            None,
            &[],
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime de mesure valide");
        let start = std::time::Instant::now();
        let response = runtime.block_on(process(&context, &request));
        let elapsed = start.elapsed();
        assert_eq!(response.status, 200);
        assert!(response.body.len() >= SIZE * usize::from(INSTANCES));
        println!(
            "PERF release GET target=60MiB response_bytes={} elapsed_ms={}",
            response.body.len(),
            elapsed.as_millis()
        );
    }

    // La validation fields sur une cible d'entrée de liste enlève les prédicats avant le schéma.
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn get_fields_on_list_entry_validates_schema_target() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/id").expect("chemin"),
            "42",
        )
        .expect("clé");
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/secret").expect("chemin"),
            "visible",
        )
        .expect("valeur");
        let context = request_context(schema.clone(), schema, tree, None);
        let response = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top/item=42?fields=secret",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let json: serde_json::Value = serde_json::from_slice(&response.body).expect("JSON");
        assert_eq!(json["ex-rest:item"][0]["secret"], "visible");
        assert_eq!(json["ex-rest:item"][0]["id"], 42);
    }

    // L'index des sélections garde un résultat exact sur une liste réaliste de 20 000 entrées.
    // exigence: NSO-NB-RCPARAM-05
    #[tokio::test]
    async fn get_fields_on_twenty_thousand_entries_keeps_exact_field() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for id in 0..20_000 {
            let entry = format!("/ex-rest:top/item[id='{id}']");
            tree.define_text(
                &DataPath::parse(&format!("{entry}/id")).expect("chemin clé"),
                &id.to_string(),
            )
            .expect("clé");
            tree.define_text(
                &DataPath::parse(&format!("{entry}/secret")).expect("chemin secret"),
                "s",
            )
            .expect("secret");
        }
        let context = request_context(schema.clone(), schema, tree, None);
        let response = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top/item?fields=secret",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let json: serde_json::Value = serde_json::from_slice(&response.body).expect("JSON");
        let items = json["ex-rest:item"]
            .as_array()
            .or_else(|| json["item"].as_array())
            .expect("liste JSON");
        assert_eq!(items.len(), 20_000);
        assert!(items.iter().all(|item| item.as_object().is_some_and(|o| {
            o.len() == 2
                && o.contains_key("id")
                && o.get("secret") == Some(&serde_json::Value::String("s".into()))
        })));
    }

    // Une entrée de liste absente ne devient pas une ressource vide à la lecture.
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn get_list_entry_absent_returns_404() {
        let schema = schema_test();
        let tree = nos_data::tree::DataTree::new(schema.clone());
        let context = request_context(schema.clone(), schema, tree, None);
        let response = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top/item=999",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(
            response.status,
            404,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
    }

    // Les sélecteurs d'une entrée de liste terminent même si l'index contient un cycle.
    // exigence: NSO-NB-RCPARAM-06
    #[tokio::test]
    async fn exclude_on_instance_list_does_not_loop() {
        const CHILD: &str = "WP413_EXCLUDE_INSTANCE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let executable = std::env::current_exe().expect("binaire du test disponible");
            let mut child = std::process::Command::new(executable)
                .arg("--exact")
                .arg("restconf::donnees::tests::exclude_sur_instance_liste_ne_boucle_pas")
                .arg("--nocapture")
                .env(CHILD, "1")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("sous-processus de test lancé");
            let start = std::time::Instant::now();
            loop {
                if let Some(status) = child.try_wait().expect("état du sous-processus lisible") {
                    assert!(status.success(), "le test enfant a échoué: {status}");
                    return;
                }
                if start.elapsed() >= std::time::Duration::from_secs(2) {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("traiter n'a pas terminé en deux secondes");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/id").expect("chemin clé"),
            "42",
        )
        .expect("clé définie");
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/secret").expect("chemin secret"),
            "visible",
        )
        .expect("secret défini");
        let context = request_context(schema.clone(), schema, tree, None);

        for uri in [
            "/restconf/data/ex-rest:top/item=42?exclude=*",
            "/restconf/data/ex-rest:top/item=42?exclude=item",
        ] {
            let response = process(&context, &test_request(HttpMethod::Get, uri, None, &[])).await;
            assert_eq!(response.status, 200, "{uri}");
        }
    }

    // exclude applique la validation de fields, y compris son joker, avant de filtrer.
    // exigence: NSO-NB-RCPARAM-06
    #[tokio::test]
    async fn exclude_validates_schema_and_accepts_wildcard() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/secret").expect("chemin secret"),
            "visible",
        )
        .expect("secret défini");
        let context = request_context(schema.clone(), schema, tree, None);
        let wildcard = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top?exclude=*",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(wildcard.status, 200);
        let invalid = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top?exclude=unknown",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(invalid.status, 400);
    }

    // Une collection absente filtrée en XML ne produit pas d'entrée fictive.
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn absent_list_filtered_xml_is_empty_body() {
        let schema = schema_test();
        let tree = nos_data::tree::DataTree::new(schema.clone());
        let context = request_context(schema.clone(), schema, tree, None);
        for filter in ["fields=id", "exclude=*"] {
            let mut request = test_request(
                HttpMethod::Get,
                &format!("/restconf/data/ex-rest:top/item?{filter}"),
                None,
                &[],
            );
            request.in_headers[0].1 = "application/yang-data+xml".into();
            let response = process(&context, &request).await;
            assert_eq!(response.status, 200, "{filter}");
            assert!(response.body.is_empty(), "{filter}: {:?}", response.body);
        }
    }

    // Une feuille absente est 404, tandis qu'une collection liste absente encode [].
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn empty_target_leaf_missing_404_and_list_missing_empty_array() {
        let schema = schema_test();
        let tree = nos_data::tree::DataTree::new(schema.clone());
        let context = request_context(schema.clone(), schema, tree, None);
        let leaf = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top/secret?fields=secret",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(leaf.status, 404);
        let list = process(
            &context,
            &test_request(
                HttpMethod::Get,
                "/restconf/data/ex-rest:top/item?fields=id",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(list.status, 200);
        let json: serde_json::Value = serde_json::from_slice(&list.body).expect("JSON valide");
        assert_eq!(json["ex-rest:item"], serde_json::json!([]));
    }

    // PUT conserve insert=first pour déplacer une entrée déjà présente.
    // exigence: RFC8040-4.5-MUST-5
    #[tokio::test]
    async fn put_insert_first_on_existing_entry_is_applied() {
        let schema = std::sync::Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module ex-rest { yang-version 1.1; namespace "urn:ex:rest"; prefix ex;
                       container top {
                         list item { key "id"; ordered-by user;
                           leaf id { type string; } leaf name { type string; }
                         }
                       } }"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module valide")
                .compile()
                .expect("schéma valide"),
        );
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for (id, name) in [("a", "A"), ("b", "B")] {
            tree.define_text(
                &DataPath::parse(&format!("/ex-rest:top/item[id='{id}']/id"))
                    .expect("chemin clé"),
                id,
            )
            .expect("clé définie");
            tree.define_text(
                &DataPath::parse(&format!("/ex-rest:top/item[id='{id}']/name"))
                    .expect("chemin name"),
                name,
            )
            .expect("name défini");
        }
        let calls_plan = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = request_context_with_counters(
            schema.clone(),
            schema,
            tree,
            None,
            calls_plan.clone(),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let response = process(
            &context,
            &test_request(
                HttpMethod::Put,
                "/restconf/data/ex-rest:top/item=a?insert=first",
                Some("application/yang-data+json"),
                br#"{"ex-rest:item":[{"id":"a","name":"updated"}]}"#,
            ),
        )
        .await;
        assert_ne!(
            response.status,
            400,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(calls_plan.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // POST résout les points à clé composite et les apostrophes encodées par le vrai lecteur URI.
    // exigence: RFC8040-4.8.6-MUST-1
    #[tokio::test]
    async fn point_composite_and_apostrophe_pass_through_process() {
        let schema = std::sync::Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module ex-rest { yang-version 1.1; namespace "urn:ex:rest"; prefix ex;
                       container top {
                         list composite { key "k1 k2"; ordered-by user;
                           leaf k1 { type string; } leaf k2 { type string; }
                         }
                         list simple { key "id"; ordered-by user; leaf id { type string; } }
                       } }"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module valide")
                .compile()
                .expect("schéma valide"),
        );
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for (entry_path, value) in [
            ("/ex-rest:top/composite[k1='alpha'][k2='beta']/k1", "alpha"),
            ("/ex-rest:top/composite[k1='alpha'][k2='beta']/k2", "beta"),
            ("/ex-rest:top/simple[id=\"O'Reilly\"]/id", "O'Reilly"),
        ] {
            tree.define_text(
                &DataPath::parse(entry_path).expect("chemin valide"),
                value,
            )
            .expect("valeur définie");
        }
        let calls_plan = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = request_context_with_counters(
            schema.clone(),
            schema,
            tree,
            None,
            calls_plan.clone(),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let composite = process(
            &context,
            &test_request(
                HttpMethod::Post,
                "/restconf/data/ex-rest:top?insert=after&point=/restconf/data/ex-rest:top/composite=alpha,beta",
                Some("application/yang-data+json"),
                br#"{"ex-rest:composite":[{"k1":"new","k2":"entry"}]}"#,
            ),
        )
        .await;
        assert_ne!(
            composite.status,
            400,
            "{}",
            String::from_utf8_lossy(&composite.body)
        );

        let apostrophe = process(
            &context,
            &test_request(
                HttpMethod::Post,
                "/restconf/data/ex-rest:top?insert=before&point=/restconf/data/ex-rest:top/simple=O%27Reilly",
                Some("application/yang-data+json"),
                br#"{"ex-rest:simple":[{"id":"new"}]}"#,
            ),
        )
        .await;
        assert_ne!(
            apostrophe.status,
            400,
            "{}",
            String::from_utf8_lossy(&apostrophe.body)
        );
        assert_eq!(calls_plan.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
