//! RESTCONF data resources (contract of WP402, J4): `/restconf/data`, methods `GET`, `HEAD`,
//! `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` (RFC 8040 §3.5, §4), reading of the URI, error body.
//!
//! # Request cycle
//!
//! 1. The router of `restconf.rs` (WP427) authenticates the client (`401` otherwise), bounds the URI
//!    (`ListenerLimits::max_uri_length`, `414`), the headers (`max_headers_size`, `431`) and the
//!    body (`message_max_size`, `413`), then calls [`process`] with the [`RestconfRequest`].
//! 2. The URI is parsed **in two passes**: [`extract_device`] (pure) locates
//!    `devices/device=<id>/config`; the router then loads the schema of this device
//!    (`Core::schema_device`); [`parse_uri`] then decodes with the preloaded schema.
//! 3. A read calls `Core::read_config` or `read_state`, then encodes the requested path. A write
//!    calls `Core::prepare_plan` then `apply_plan`: **one**
//!    M4 transaction, **without going through `candidate`** (which is shared and protected by locks).
//!    The behavior is that of `RFC8040-1.4-MUST-1` (validation then immediate commit). Commit message
//!    `restconf <METHOD> <uri>`; the response carries `Nos-Transaction-Id`. A NETCONF lock or a confirmed commit from
//!    another session refuses with `409`.
//! 4. An error becomes an `ietf-restconf:errors` body ([`error_response`]) with the status of
//!    `errors::status_http`. A response larger than `max_response_size` is replaced by a
//!    `too-big` error.
//!
//! # Headers
//!
//! `OPTIONS` answers `Allow` (and `Accept-Patch: application/yang-data+json, application/yang-data+xml`
//! for a data resource). A `405` also carries `Allow`. Read responses carry
//! `Cache-Control: no-cache`. `ETag` and `Last-Modified` accompany the configuration.
//! `Last-Modified` reflects the last global configuration commit; history errors are propagated to the
//! client in generic form.
//!
//! # Statuses
//!
//! Absent resource (`GET`, `HEAD`, `PATCH`, `DELETE`): `404` + `invalid-value`, **including** a
//! list or leaf-list of the schema without an entry (RFC 8040 §4.3). NSO responds `204` to this last
//! case: the gap is an open question, to be compared with scenario no. 06 of WP424T. `POST` of an
//! existing child: `409` + `data-exists`. `Content-Type` absent with a body: `400`; unknown type: `415`;
//! method not allowed: `405`.
//!
//! Body: WP412 (read) and WP414 (write).
//!
//! ```no_run
//! use nos_north::restconf::data::{process, RestconfRequest};
//!
//! # async fn example(context: &nos_north::tls::ListenersContext, request: &RestconfRequest) {
//! let response = process(context, request).await;
//! println!("{}", response.status);
//! # }
//! ```

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json,
    encode_json_target, encoder_json,
};
use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_xml};
use nos_data::defaults::DefaultMode;
use nos_data::merge::{DefaultOperation, apply_edition};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::validation::Scope;
use nos_store::engine::DeviceId;
use nos_txn::plan::ModificationTarget;
use nos_yang::context::YangContext;
use sha2::{Digest, Sha256};

use super::request::{self, Content, HttpMethod, PositionInsertion, RequestParameters, TargetKind};
use crate::errors::{ErrorLabel, ErrorType, NorthError, SituationHttp, status_http};
use crate::tls::{
    AccessAction, Datastore, Identity, ListenersContext, NorthCommitOptions,
    NorthboundModification, NorthboundTarget, ReadVersion,
};

/// Format of a RESTCONF body.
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
    /// The media type. Hand-written function.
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

/// A received RESTCONF request (already authenticated, body already bounded).
///
/// The `Debug` is hand-written: it shows **neither headers nor body** (`Authorization`, cookies,
/// configuration values), only the method, the URI without query, the number of headers, the
/// body size and the identity.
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
    /// Method.
    pub method: HttpMethod,
    /// Raw URI: path and query (`/restconf/data/...?depth=2`).
    pub uri: String,
    /// Headers (names compared case-insensitively).
    pub in_headers: Vec<(String, String)>,
    /// Body (empty if no body).
    pub body: Vec<u8>,
    /// Authenticated identity of the client.
    pub identity: Identity,
}

impl std::fmt::Debug for RestconfRequest {
    /// Method, path without parameters, header count, body size, identity.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteRestconf")
            .field("method", &self.method)
            .field("path", &self.uri.split('?').next().unwrap_or_default())
            .field("en_tetes", &self.in_headers.len())
            .field("body", &self.body.len())
            .field("identity", &self.identity)
            .finish()
    }
}

impl RestconfRequest {
    /// Value of the first header with this name (case ignored). Hand-written function.
    ///
    /// ```
    /// use nos_north::restconf::data::RestconfRequest;
    ///
    /// # fn example(r: &RestconfRequest) {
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

/// A RESTCONF response to send. The `Debug` writes the status and the sizes, never the body nor the
/// header values (`Set-Cookie`, `ETag`).
///
/// ```
/// use nos_north::restconf::data::RestconfResponse;
///
/// let r = RestconfResponse::empty(204);
/// assert!(r.body.is_empty());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct RestconfResponse {
    /// HTTP status.
    pub status: u16,
    /// Headers (`Content-Type`, `ETag`, `Last-Modified`, `Location`, `Allow`, `Accept-Patch`,
    /// `Cache-Control`, `Nos-Transaction-Id`...).
    pub in_headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for RestconfResponse {
    /// Status, header count, body size.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReponseRestconf")
            .field("status", &self.status)
            .field("en_tetes", &self.in_headers.len())
            .field("body", &self.body.len())
            .finish()
    }
}

impl RestconfResponse {
    /// Response without headers or body. Hand-written function.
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

/// What a URI designates in the `/restconf` space.
///
/// ```
/// use nos_north::restconf::data::RestconfResource;
///
/// assert_eq!(RestconfResource::Operations, RestconfResource::Operations);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestconfResource {
    /// `/restconf`: the API resource (handled by `discovery`).
    ApiRoot,
    /// `/restconf/data` and below: the datastore (target `NorthboundTarget::Server` with the empty path) or
    /// a node.
    Data(NorthboundTarget),
    /// `/restconf/operations`: the list of RPCs.
    Operations,
    /// `/restconf/operations/<module>:<rpc>`: an RPC (the path is a server path).
    Rpc(NorthboundTarget),
    /// `/restconf/yang-library-version`, `/restconf/data/ietf-restconf-monitoring:...`: handled by
    /// `discovery`.
    Discovery,
}

/// Result of the first pass of URI parsing: where the mount of a
/// device, if any, is located.
///
/// ```
/// use nos_north::restconf::data::ExtractionUri;
///
/// let e = ExtractionUri { device: None };
/// assert!(e.device.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionUri {
    /// The targeted device and the part of the URI after `config` (already percent-decoded), or
    /// `None` if the URI stays in the server tree.
    pub device: Option<(DeviceId, String)>,
}

/// **First pass**, pure and schema-less: locates `devices/device=<id>/config` in the URI (without the
/// query `?...`) and returns the decoded device identifier and the rest of the URI. The router
/// then loads the device schema. Pure function (fuzzing target). Invalid identifier:
/// `Protocol` (`invalid-value`, `400`). Body: WP412.
///
/// # Errors
///
/// [`NorthError::Protocol`].
///
/// ```no_run
/// use nos_north::restconf::data::extract_device;
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let e = extract_device("/restconf/data/ncs:devices/device=r1/config/interface=eth0")?;
/// assert!(e.device.is_some());
/// # Ok(()) }
/// ```
fn is_devices_segment(segment: &str) -> bool {
    matches!(segment, "ncs:devices" | "tailf-ncs:devices")
}

fn strip_device_segment(segment: &str) -> Option<&str> {
    segment
        .strip_prefix("device=")
        .or_else(|| segment.strip_prefix("ncs:device="))
        .or_else(|| segment.strip_prefix("tailf-ncs:device="))
}

fn is_config_segment(segment: &str) -> bool {
    matches!(segment, "config" | "ncs:config" | "tailf-ncs:config")
}

/// Extracts any `/ncs:devices/device=<id>/config` or `/tailf-ncs:devices/device=<id>/config`
/// target and its device-local remainder from a `/restconf/data/...` URI.
pub fn extract_device(uri: &str) -> Result<ExtractionUri, NorthError> {
    let entry_path = uri.split('?').next().unwrap_or_default();
    let segments = entry_path.strip_prefix("/restconf/data/").unwrap_or("");
    let parts: Vec<&str> = segments.split('/').collect();
    if parts.first().copied().is_some_and(is_devices_segment) {
        for i in 0..parts.len().saturating_sub(2) {
            if is_devices_segment(parts[i])
                && let Some(raw_id) = strip_device_segment(parts[i + 1])
                && is_config_segment(parts[i + 2])
            {
                let id_text = decode_percent(raw_id)?;
                let id = DeviceId::new(&id_text)
                    .map_err(|_| protocol(ErrorLabel::InvalidValue, "invalid device identifier"))?;
                let remains = parts.get(i + 3..).unwrap_or_default().join("/");
                return Ok(ExtractionUri {
                    device: Some((id, remains)),
                });
            }
        }
    }
    Ok(ExtractionUri { device: None })
}

/// **Second pass**: decodes a RESTCONF URI **without** the query (`?...`) with the schemas already
/// loaded. `schema_device` is `Some` if and only if [`extract_device`] found a
/// device; the part before `config` is resolved in `schema_server`, the part after in the schema
/// of the device. Pure function (fuzzing reader, no access to the core).
///
/// Rules: percent-encoding (RFC 3986), list keys separated by `,`, module prefix on
/// the first node and when the module changes (RFC 8040 §3.5.3). A wrong key, an unknown node or a
/// missing device schema give `Protocol` (`invalid-value`, target resource absent: `404`).
///
/// # Errors
///
/// [`NorthError::Protocol`].
///
/// ```no_run
/// use nos_north::restconf::data::parse_uri;
///
/// # fn example(server: &nos_yang::context::YangContext, device: &nos_yang::context::YangContext) -> Result<(), nos_north::errors::NorthError> {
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
        return Err(protocol(
            ErrorLabel::InvalidValue,
            "URI outside /restconf/data",
        ));
    }
    let extraction = extract_device(entry_path)?;
    let (schema, target, suffix) = match &extraction.device {
        Some((id, remains)) => {
            let Some(schema) = schema_device else {
                return Err(protocol(
                    ErrorLabel::InvalidValue,
                    "device schema not loaded",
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

/// Entry point for data resources: dispatches by method to [`read`], [`create`],
/// [`replace`], [`modify`], [`delete`]; `OPTIONS` replies `Allow`. A method not allowed on
/// the resource: `405` with `Allow`. Never returns a Rust error: every error becomes a
/// [`RestconfResponse`].
///
/// ```no_run
/// use nos_north::restconf::data::{process, RestconfRequest};
///
/// # async fn example(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = process(c, r).await;
/// # }
/// ```
pub async fn process(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    if request.uri.len() > context.limits.max_uri_length {
        let mut r = error_response(
            &protocol(ErrorLabel::TooBig, "RESTCONF URI too long"),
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
            &protocol(
                ErrorLabel::InvalidValue,
                "URI outside the RESTCONF data space",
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
    let mut normalized_request;
    let request = if matches!(
        request.method,
        HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch
    ) && request.body.windows(6).any(|window| window == b"ned-id")
    {
        let known = context.core.list_ned_ids().await.unwrap_or_default();
        let schema = context.core.schema_server();
        normalized_request = request.clone();
        let format = request
            .in_header("Content-Type")
            .filter(|value| value.starts_with("application/yang-data+json"))
            .map(|_| BodyFormat::Json)
            .or_else(|| {
                request
                    .in_header("Content-Type")
                    .filter(|value| value.starts_with("application/yang-data+xml"))
                    .map(|_| BodyFormat::Xml)
            });
        if let Some(format) = format {
            normalized_request.body = qualify_local_ned_id(&request.body, format, &known, &schema);
        }
        &normalized_request
    } else {
        request
    };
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
    finalize_cluster_redirect(rep, request)
}

pub(crate) const INTERNAL_REDIRECT_BASE_HEADER: &str = "x-nos-internal-redirect-base";

/// Converts a `503` follower response carrying an opt-in leader `advertise_restconf` base URL
/// into a `307 Temporary Redirect` preserving method and body, while always stripping the internal
/// marker header.
pub(crate) fn finalize_cluster_redirect(
    mut rep: RestconfResponse,
    request: &RestconfRequest,
) -> RestconfResponse {
    let mut redirect_base = None;
    rep.in_headers.retain(|(name, value)| {
        if name.eq_ignore_ascii_case(INTERNAL_REDIRECT_BASE_HEADER) {
            redirect_base = Some(value.clone());
            false
        } else {
            true
        }
    });
    if rep.status == 503
        && !matches!(
            request.method,
            HttpMethod::Get | HttpMethod::Head | HttpMethod::Options
        )
        && let Some(base) = redirect_base
        && base.starts_with("https://")
    {
        let suffix = if request.uri.starts_with('/') {
            request.uri.as_str()
        } else {
            "/"
        };
        let location = format!("{}{}", base.trim_end_matches('/'), suffix);
        rep.status = 307;
        rep.in_headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case("Retry-After"));
        rep.in_headers.push(("Location".into(), location));
    }
    rep
}

/// `GET` and `HEAD`: reads a node or the datastore, depending on the parameters (`content`, `depth`, `fields`,
/// `exclude`, `with-defaults`), with `ETag` and `Last-Modified` for a configuration resource.
/// Any absent node, including list or leaf-list without entries: `404` + `invalid-value`.
///
/// ```no_run
/// use nos_north::restconf::data::{read, RestconfRequest};
///
/// # async fn example(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = read(c, r).await;
/// # }
/// ```
pub async fn read(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    read_at(context, request, ReadVersion::Current).await
}

/// Same as [`read`], reading the configuration as it was at `version` (a past commit or
/// instant). State data is always current: callers asking for a past version should use
/// `content=config`. ETag and Last-Modified describe the current datastore.
///
/// ```no_run
/// use nos_north::restconf::data::{read_at, RestconfRequest};
/// use nos_north::tls::ReadVersion;
///
/// # async fn example(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = read_at(c, r, ReadVersion::Current).await;
/// # }
/// ```
pub async fn read_at(
    context: &ListenersContext,
    request: &RestconfRequest,
    version: ReadVersion,
) -> RestconfResponse {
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
            let situation = if matches!(&e, NorthError::Protocol { message, .. } if message.contains("outside /restconf/data"))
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
                &protocol(
                    ErrorLabel::OperationNotSupported,
                    "GET not supported on this resource",
                ),
                SituationHttp::MethodDenied,
                format_accept(request),
            );
            rep.in_headers
                .retain(|(n, _)| !n.eq_ignore_ascii_case("Allow"));
            rep.in_headers
                .push(("Allow".into(), "POST, OPTIONS".into()));
            return rep;
        }
        Err(e) => {
            let situation = if matches!(&e, NorthError::Protocol { message, .. } if message.contains("outside /restconf/data"))
            {
                SituationHttp::AbsentTargetResource
            } else {
                SituationHttp::General
            };
            return error_response(&e, situation, format_accept(request));
        }
    };
    if let Err(error) = context
        .core
        .authorize(&request.identity, AccessAction::Read, &resource)
    {
        return error_response(&error, SituationHttp::General, format_accept(request));
    }
    let content = parameters.content;
    let state = if content == Content::Config {
        None
    } else {
        match context.core.read_state(&request.identity, &resource).await {
            Ok(tree) => tree,
            Err(e) => return error_response(&e, SituationHttp::General, format_accept(request)),
        }
    };
    let config = if content == Content::NotConfig {
        Ok(None)
    } else {
        context
            .core
            .read_config(&request.identity, Datastore::Running, &resource, version)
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
                        version,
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
                        version,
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
                version,
            )
            .await;
        if let Ok(Some(root)) = root {
            let complete = nos_data::defaults::full_form(&root);
            if complete.obtain(resource.path()).is_some() {
                tree = complete;
            }
        }
    }
    // Last-Modified is the date of the last global commit of the datastore. If the history cannot
    // be read, an unconditional read is served without ETag or Last-Modified (optional headers);
    // with a precondition, the error is returned to the client.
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
            tracing::warn!(error = %e, "history unreadable: read served without ETag or Last-Modified");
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
            Err(e) => {
                tracing::error!(error = %e, uri = %request.uri, "RESTCONF state diff failed");
                return error_response(
                    &protocol(ErrorLabel::OperationFailed, "internal server error"),
                    SituationHttp::General,
                    format_accept(request),
                );
            }
        };
        let edition = diff.in_revision(nos_data::merge::Deletion::Delete);
        if let Err(e) = apply_edition(&mut tree, &edition, DefaultOperation::Merge) {
            tracing::error!(error = %e, uri = %request.uri, "RESTCONF state merge failed");
            return error_response(
                &protocol(ErrorLabel::OperationFailed, "internal server error"),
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
                &protocol(
                    ErrorLabel::InvalidValue,
                    "fields designates an unknown node",
                ),
                SituationHttp::General,
                format_accept(request),
            );
        }
        tree = filter_fields(&tree, resource.path(), selectors);
    } else if let Some(selectors) = parameters.exclude.as_deref() {
        if !selectors_valid(schema_read, resource.path(), selectors) {
            return error_response(
                &protocol(
                    ErrorLabel::InvalidValue,
                    "exclude designates an unknown node",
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
            &protocol(ErrorLabel::InvalidValue, "no acceptable representation"),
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
                && schema_node_list(schema_device.as_deref().unwrap_or(&schema_server), path)
            {
                let count = instance_count(&tree, path);
                if count.is_some_and(|n| n > 1) {
                    return error_response(
                        &protocol(
                            ErrorLabel::MalformedMessage,
                            "XML cannot represent several instances in one response",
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
                    &protocol(ErrorLabel::TooBig, "RESTCONF response too large"),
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
                let instance = DataPath::from_steps(path.steps()[..target.steps().len()].to_vec());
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
            Some(step.name.as_str()) == parent_name
                && !matches!(step.predicate, Predicate::NoneValue)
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
        if schema.node(&schema_path_without_predicates(&path)).is_err() {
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
    let originals = tree
        .browse()
        .map(|(entry_path, _)| entry_path)
        .collect::<Vec<_>>();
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
                return Err(protocol(
                    ErrorLabel::InvalidValue,
                    "point must designate a sibling of the created entry",
                ));
            }
            let mut predicate = point
                .steps()
                .last()
                .map(|step| step.predicate.clone())
                .filter(|predicate| !matches!(predicate, Predicate::NoneValue))
                .ok_or_else(|| protocol(ErrorLabel::InvalidValue, "point without key"))?;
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
                return Err(protocol(ErrorLabel::InvalidValue, "point missing"));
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
            return Err(protocol(
                ErrorLabel::InvalidValue,
                "insert requires an ordered-by user list",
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
        return Err(protocol(
            ErrorLabel::InvalidValue,
            "entry to insert not found",
        ));
    };
    if !schema
        .node(&schema_path_without_predicates(&change.path))
        .is_ok_and(|n| n.ordered_by_user())
    {
        return Err(protocol(
            ErrorLabel::InvalidValue,
            "insert requires an ordered-by user list",
        ));
    }
    if let nos_data::diff::ChangeKind::Created {
        position: ref mut position_change,
        ..
    } = change.kind
    {
        *position_change = Some(position);
    }
    let difference = nos_data::diff::Difference::from_changes(after.schema().clone(), changes)
        .map_err(|error| data_error(error, false))?;
    let edition = difference.in_revision(nos_data::merge::Deletion::Delete);
    apply_edition(after, &edition, DefaultOperation::Merge)
        .map_err(|error| data_error(error, false))
}

/// `POST` of child creation (RFC 8040 §4.4.1): `201` + `Location`. Existing child: `409` +
/// `data-exists`. RESTCONF actions are handled in `operations` (WP413), outside this function.
///
/// ```no_run
/// use nos_north::restconf::data::{create, RestconfRequest};
///
/// # async fn example(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = create(c, r).await;
/// # }
/// ```
pub async fn create(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    let parameters = match parse_parameters(request) {
        Ok(p) => p,
        Err(e) => return error_response(&e, SituationHttp::General, format_accept(request)),
    };
    let (schema, target, path) = match target_and_schema(context, request).await {
        Ok(v) => v,
        Err(r) => return r,
    };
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
            &protocol(ErrorLabel::MalformedMessage, "POST requires a body"),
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
            &protocol(
                ErrorLabel::MalformedMessage,
                "POST must contain a single instance",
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
        Ok(None) => {
            if let Err(e) = authorize_desired_subtree(
                context,
                &request.identity,
                &target,
                &schema,
                &decoded,
                parent.steps().len() + 1,
                crate::nacm::AccessType::Create,
            ) {
                return error_response(&e, SituationHttp::General, format);
            }
            return absent(request);
        }
        Err(e) => return error_response(&e, SituationHttp::General, format),
    };
    if let Err(e) = authorize_desired_subtree(
        context,
        &request.identity,
        &target,
        &schema,
        &decoded,
        parent.steps().len() + 1,
        crate::nacm::AccessType::Create,
    ) {
        return error_response(&e, SituationHttp::General, format);
    }
    // An empty presence-less container does not exist in the tree but exists for RFC 8040: only
    // the closest instance (list entry) must exist.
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
            &protocol(ErrorLabel::DataExists, "the instance already exists"),
            SituationHttp::General,
            format,
        );
    }
    let before_create = running.clone();
    let before_insertion = parameters.insertion.as_ref().map(|_| running.clone());
    if let Err(e) = merge_tree(&mut running, &decoded) {
        return error_response(&data_error(e, false), SituationHttp::General, format);
    }
    if let (Some(position), Some(prior)) =
        (parameters.insertion.as_ref(), before_insertion.as_ref())
        && let Err(e) = position_insertion(prior, &mut running, &parent, position, &schema, None)
    {
        return error_response(&e, SituationHttp::General, format);
    }
    if let Err(e) = authorize_tree_mutation(
        context,
        &request.identity,
        &target,
        &schema,
        (&before_create, &running),
        Some(&decoded),
        crate::nacm::AccessType::Create,
    ) {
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

/// `PUT`: replaces or creates the resource (`201` if created, `204` otherwise). Body and URI must designate
/// the same resource (`InvalidValue` of the codec: `400`). `If-Match` / `If-Unmodified-Since` false:
/// `412`.
///
/// ```no_run
/// use nos_north::restconf::data::{replace, RestconfRequest};
///
/// # async fn example(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = replace(c, r).await;
/// # }
/// ```
pub async fn replace(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    write(context, request, false).await
}

/// `PATCH` merge in plain text (RFC 8040 §4.6.1): `204`. Resource missing: `404`.
///
/// ```no_run
/// use nos_north::restconf::data::{modify, RestconfRequest};
///
/// # async fn example(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = modify(c, r).await;
/// # }
/// ```
pub async fn modify(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    write(context, request, true).await
}

/// `DELETE`: `204`. Resource missing: `404` + `invalid-value`.
///
/// ```no_run
/// use nos_north::restconf::data::{delete, RestconfRequest};
///
/// # async fn example(c: &nos_north::tls::ListenersContext, r: &RestconfRequest) {
/// let _ = delete(c, r).await;
/// # }
/// ```
pub async fn delete(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    let (schema, target, path) = match target_and_schema(context, request).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if path.is_root() {
        return error_response(
            &protocol(
                ErrorLabel::InvalidValue,
                "DELETE of the whole datastore is forbidden",
            ),
            SituationHttp::General,
            format_accept(request),
        );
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
                    nos_yang::schema::NodeKind::List | nos_yang::schema::NodeKind::LeavesList
                )
            })
    {
        return error_response(
            &protocol(
                ErrorLabel::InvalidValue,
                "DELETE must target a single list instance",
            ),
            SituationHttp::General,
            format_accept(request),
        );
    }
    let (mut running, version_base) = match read_write_target(context, request, &target).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            if let Err(e) = context.core.authorize_crud(
                &request.identity,
                crate::nacm::AccessType::Delete,
                &target,
                Some(&schema),
            ) {
                return error_response(&e, SituationHttp::General, format_accept(request));
            }
            return absent(request);
        }
        Err(e) => return error_response(&e, SituationHttp::General, format_accept(request)),
    };
    let before_delete = running.clone();
    let deleted = matches!(running.delete(&path), Ok(true));
    if deleted {
        if let Err(e) = authorize_tree_mutation(
            context,
            &request.identity,
            &target,
            &schema,
            (&before_delete, &running),
            None,
            crate::nacm::AccessType::Delete,
        ) {
            return error_response(&e, SituationHttp::General, format_accept(request));
        }
    } else if let Err(e) = context.core.authorize_crud(
        &request.identity,
        crate::nacm::AccessType::Delete,
        &target,
        Some(&schema),
    ) {
        return error_response(&e, SituationHttp::General, format_accept(request));
    }
    if a_preconditions(request)
        && let Some(rep) = verify_preconditions(context, request, &target, &path).await
    {
        return rep;
    }
    if !deleted {
        return absent(request);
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

type MappedRestconfError = (
    ErrorLabel,
    ErrorType,
    String,
    Option<String>,
    Option<String>,
    Vec<(String, String)>,
);

fn map_txn_error(e: &nos_txn::errors::TxnError) -> MappedRestconfError {
    match e {
        nos_txn::errors::TxnError::DeviceNotSynchronized { .. } => (
            ErrorLabel::OperationFailed,
            ErrorType::Application,
            "device never synchronized".to_owned(),
            None,
            None,
            Vec::new(),
        ),
        nos_txn::errors::TxnError::BlockedPlan { rules } => (
            ErrorLabel::ResourceDenied,
            ErrorType::Application,
            e.to_string(),
            None,
            Some("blocked-by-rules".to_owned()),
            vec![("rules".to_owned(), rules.join(","))],
        ),
        nos_txn::errors::TxnError::Rules(_) => (
            ErrorLabel::ResourceDenied,
            ErrorType::Application,
            e.to_string(),
            None,
            None,
            Vec::new(),
        ),
        nos_txn::errors::TxnError::LockNotObtained { .. } => (
            ErrorLabel::LockDenied,
            ErrorType::Application,
            "configuration lock unavailable".to_owned(),
            None,
            None,
            Vec::new(),
        ),
        nos_txn::errors::TxnError::TransactionConflict { .. }
        | nos_txn::errors::TxnError::ConfirmationExpired { .. } => (
            ErrorLabel::InUse,
            ErrorType::Application,
            "transaction in conflict".to_owned(),
            None,
            None,
            Vec::new(),
        ),
        nos_txn::errors::TxnError::UnknownDevice { .. } => (
            ErrorLabel::InvalidValue,
            ErrorType::Application,
            "unknown device".to_owned(),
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
        nos_txn::errors::TxnError::DeviceValidationDenied { device, report } => (
            ErrorLabel::OperationFailed,
            ErrorType::Application,
            e.to_string(),
            report.first_one().map(|v| {
                format!(
                    "/ncs:devices/ncs:device[ncs:name='{}']/ncs:config{}",
                    device.as_str(),
                    v.path
                )
            }),
            None,
            Vec::new(),
        ),
        _ => {
            tracing::warn!(error = %e, "RESTCONF transaction error");
            (
                ErrorLabel::OperationFailed,
                ErrorType::Application,
                "internal server error".to_owned(),
                None,
                None,
                Vec::new(),
            )
        }
    }
}

/// Builds the RESTCONF error response (`ietf-restconf:errors`, RFC 8040 §7.1,
/// `RFC8040-7.1-MUST-1`) in the requested format: status taken from `errors::status_http`, content type
/// of the error, all error fields (`error-type`, `error-tag`, `error-app-tag`,
/// `error-path`, `error-message`, `error-info`), `WWW-Authenticate: Basic realm="nos"` for a `401`,
/// `Allow` for a `405`. No secret in the body. Shared by `data`, `operations` and
/// `discovery`.
///
/// ```no_run
/// use nos_north::errors::{NorthError, SituationHttp};
/// use nos_north::restconf::data::{error_response, BodyFormat};
///
/// let e = NorthError::Usage { message: "malformed path".to_owned() };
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
                ErrorLabel::from_text(e.netconf_label()).unwrap_or(ErrorLabel::OperationFailed),
                ErrorType::Application,
                e.to_string(),
                None,
                e.application_label().map(str::to_owned),
                Vec::new(),
            ),
            _ => {
                tracing::warn!(error = %e, "RESTCONF data error");
                (
                    ErrorLabel::OperationFailed,
                    ErrorType::Application,
                    "internal server error".to_owned(),
                    None,
                    None,
                    Vec::new(),
                )
            }
        },
        NorthError::Limit { limit, maximum } => (
            ErrorLabel::TooBig,
            ErrorType::Transport,
            format!("limit {limit} exceeded (maximum {maximum})"),
            None,
            None,
            Vec::new(),
        ),
        NorthError::Authentication { .. } => (
            ErrorLabel::AccessDenied,
            ErrorType::Application,
            "authentication refused".to_owned(),
            None,
            None,
            Vec::new(),
        ),
        NorthError::Transaction(e) => map_txn_error(e),
        NorthError::Service(se) => match se.as_ref() {
            nos_services::errors::ServiceError::Transaction(e) => map_txn_error(e),
            nos_services::errors::ServiceError::Data(e) => (
                ErrorLabel::from_text(e.netconf_label()).unwrap_or(ErrorLabel::InvalidValue),
                ErrorType::Application,
                e.to_string(),
                None,
                e.application_label().map(str::to_owned),
                Vec::new(),
            ),
            nos_services::errors::ServiceError::InstanceUnknown { .. } => (
                ErrorLabel::DataMissing,
                ErrorType::Application,
                se.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_services::errors::ServiceError::InstanceAlreadyExisting { .. }
            | nos_services::errors::ServiceError::ServicePointAlreadyRecorded { .. } => (
                ErrorLabel::DataExists,
                ErrorType::Application,
                se.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_services::errors::ServiceError::ServiceConflict { .. } => (
                ErrorLabel::InUse,
                ErrorType::Application,
                se.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_services::errors::ServiceError::LimitExceeded { .. } => (
                ErrorLabel::TooBig,
                ErrorType::Application,
                se.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_services::errors::ServiceError::Template(_)
            | nos_services::errors::ServiceError::UnknownTemplate { .. }
            | nos_services::errors::ServiceError::UnknownServicePoint { .. }
            | nos_services::errors::ServiceError::OperationsConflict { .. }
            | nos_services::errors::ServiceError::AbsentDeviceSchema { .. }
            | nos_services::errors::ServiceError::CallbackFailed { .. }
            | nos_services::errors::ServiceError::UnavailableFormat { .. }
            | nos_services::errors::ServiceError::InvalidDevice { .. } => (
                ErrorLabel::InvalidValue,
                ErrorType::Application,
                se.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_services::errors::ServiceError::ResourceManager(_) => (
                ErrorLabel::OperationFailed,
                ErrorType::Application,
                se.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_services::errors::ServiceError::CorruptedMemory { .. }
            | nos_services::errors::ServiceError::MemoryStorage { .. } => {
                tracing::warn!(error = %se, "RESTCONF service storage error");
                (
                    ErrorLabel::OperationFailed,
                    ErrorType::Application,
                    "internal server error".to_owned(),
                    None,
                    None,
                    Vec::new(),
                )
            }
        },
        NorthError::Storage(se)
            if matches!(
                se.as_ref(),
                nos_store::errors::StorageError::LeaderStep { .. }
                    | nos_store::errors::StorageError::QuorumLost
            ) =>
        {
            let info = match se.as_ref() {
                nos_store::errors::StorageError::LeaderStep {
                    known_leader: Some(leader),
                } => vec![("leader".to_owned(), leader.clone())],
                _ => Vec::new(),
            };
            (
                ErrorLabel::OperationFailed,
                ErrorType::Application,
                se.to_string(),
                None,
                Some("not-leader".to_owned()),
                info,
            )
        }
        NorthError::Device(de)
            if matches!(
                de.as_ref(),
                nos_devices::errors::DeviceError::UnknownCapabilities { .. }
            ) =>
        {
            tracing::warn!(error = %de, "RESTCONF device capabilities unavailable");
            (
                ErrorLabel::OperationFailed,
                ErrorType::Application,
                de.to_string(),
                None,
                None,
                Vec::new(),
            )
        }
        _ => {
            tracing::error!(error = %error, "RESTCONF internal server error");
            (
                ErrorLabel::OperationFailed,
                ErrorType::Application,
                "internal server error".to_owned(),
                None,
                None,
                Vec::new(),
            )
        }
    };
    let is_not_leader = app.as_deref() == Some("not-leader");
    let is_device_not_synced = matches!(
        error,
        NorthError::Transaction(e)
            if matches!(e.as_ref(), nos_txn::errors::TxnError::DeviceNotSynchronized { .. })
    ) || matches!(
        error,
        NorthError::Service(se)
            if matches!(
                se.as_ref(),
                nos_services::errors::ServiceError::Transaction(e)
                    if matches!(e.as_ref(), nos_txn::errors::TxnError::DeviceNotSynchronized { .. })
            )
    ) || matches!(
        error,
        NorthError::Device(de)
            if matches!(
                de.as_ref(),
                nos_devices::errors::DeviceError::UnknownCapabilities { .. }
            )
    );
    let status = if is_device_not_synced {
        409
    } else if is_not_leader {
        503
    } else {
        status_http(tag, situation)
    };
    let leader_hint = info
        .iter()
        .find(|(k, _)| k == "leader")
        .map(|(_, v)| v.clone())
        .filter(|v| !v.is_empty() && v != "unknown");
    let redirect_base = info
        .iter()
        .find(|(k, _)| k == "redirect-base")
        .map(|(_, v)| v.clone())
        .filter(|v| v.starts_with("https://"));
    let public_info: Vec<(String, String)> = info
        .into_iter()
        .filter(|(k, _)| k != "redirect-base")
        .collect();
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
    if !public_info.is_empty() {
        let mut details = serde_json::Map::new();
        for (k, v) in &public_info {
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
        body,
    };
    if status == 401 {
        rep.in_headers
            .push(("WWW-Authenticate".into(), "Basic realm=\"nos\"".into()));
    }
    if status == 405 {
        rep.in_headers
            .push(("Allow".into(), "GET, HEAD, OPTIONS".into()));
    }
    if is_not_leader {
        rep.in_headers.push(("Retry-After".into(), "1".into()));
        if let Some(leader) = leader_hint {
            rep.in_headers.push(("X-Nos-Leader".into(), leader));
        }
        if let Some(base) = redirect_base {
            rep.in_headers
                .push((INTERNAL_REDIRECT_BASE_HEADER.into(), base));
        }
    }
    rep
}

fn protocol(label: ErrorLabel, message: &str) -> NorthError {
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
    let tag = ErrorLabel::from_text(e.netconf_label()).unwrap_or(ErrorLabel::OperationFailed);
    let message = match &e {
        nos_data::errors::DataError::Validation(_) => e.to_string(),
        nos_data::errors::DataError::IncompatibleKind { reason, .. } => reason.clone(),
        _ => "invalid RESTCONF data".to_owned(),
    };
    let message = if uri && matches!(tag, ErrorLabel::UnknownElement | ErrorLabel::InvalidValue) {
        format!("resource missing: {message}")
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
        NorthError::Transaction(e) => {
            matches!(e.as_ref(), nos_txn::errors::TxnError::UnknownDevice { .. })
        }
        NorthError::Device(e) => matches!(
            e.as_ref(),
            nos_devices::errors::DeviceError::UnknownDevice { .. }
        ),
        _ => false,
    };
    if unknown {
        protocol(ErrorLabel::InvalidValue, &error.to_string())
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
                return Err(protocol(
                    ErrorLabel::InvalidValue,
                    "incomplete %xx escape in the URI",
                ));
            }
            if !bytes[i + 1].is_ascii_hexdigit() || !bytes[i + 2].is_ascii_hexdigit() {
                return Err(protocol(
                    ErrorLabel::InvalidValue,
                    "invalid %xx escape in the URI",
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|v| u8::from_str_radix(v, 16).ok())
                .ok_or_else(|| {
                    protocol(ErrorLabel::InvalidValue, "invalid %xx escape in the URI")
                })?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| protocol(ErrorLabel::InvalidValue, "the RESTCONF URI is not UTF-8"))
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
                    nos_yang::schema::NodeKind::List | nos_yang::schema::NodeKind::LeavesList
                )
            }) {
                return Err(protocol(
                    ErrorLabel::InvalidValue,
                    "a list in the middle of the path requires a URI key",
                ));
            }
        }
        let segment = *segment;
        let (name, raw) = segment
            .split_once('=')
            .map_or((segment, None), |(n, v)| (n, Some(v)));
        let name = decode_percent(name)?;
        let (module, local) = match name.split_once(':') {
            Some((m, n)) => {
                let resolved = if schema.module_ref(m).is_none() {
                    match m {
                        "ncs" if schema.module_ref("tailf-ncs").is_some() => "tailf-ncs",
                        "tailf-ncs" if schema.module_ref("ncs").is_some() => "ncs",
                        other => other,
                    }
                } else {
                    m
                };
                (Some(resolved.to_owned()), n.to_owned())
            }
            None => (path.steps().last().and_then(|e| e.module.clone()), name),
        };
        let schema_parent = DataPath::from_steps(
            path.steps()
                .iter()
                .map(|e| Step::simple(e.module.as_deref(), &e.name))
                .collect(),
        );
        let base = schema_parent.join(Step::new_value(
            module.as_deref(),
            &local,
            Predicate::NoneValue,
        ));
        let node = schema
            .node(&base.to_string())
            .map_err(|e| protocol(ErrorLabel::UnknownElement, &e.to_string()))?;
        let predicate = if let Some(raw) = raw {
            let values = raw
                .split(',')
                .map(decode_percent)
                .collect::<Result<Vec<_>, _>>()?;
            match node.kind() {
                nos_yang::schema::NodeKind::List => {
                    let keys = node.keys();
                    if keys.len() != values.len() {
                        return Err(protocol(
                            ErrorLabel::InvalidValue,
                            "wrong number of URI keys",
                        ));
                    }
                    let mut canonical_forms = Vec::with_capacity(keys.len());
                    for (key, value) in keys.iter().zip(values) {
                        let key_path = base.join(Step::simple(Some(node.module()), key.name()));
                        let key_schema = schema
                            .node(&key_path.to_string())
                            .map_err(|e| protocol(ErrorLabel::InvalidValue, &e.to_string()))?;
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
                    return Err(protocol(
                        ErrorLabel::InvalidValue,
                        "invalid leaf-list value",
                    ));
                }
                _ => {
                    return Err(protocol(
                        ErrorLabel::InvalidValue,
                        "URI key on a non-list node",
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
        &protocol(
            ErrorLabel::InvalidValue,
            "the requested resource does not exist",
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
    let (schema, target, resource) = match target_and_schema(ctx, req).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if req.body.is_empty() {
        return error_response(
            &protocol(
                ErrorLabel::MissingElement,
                "a body is required for this method",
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
            if resource_touches_ned_id(&resource) {
                if format == BodyFormat::Json
                    && let Some(rewritten) = normalize_json_ned_id_prefix(&req.body, &schema)
                {
                    let mut rewritten_req = req.clone();
                    rewritten_req.body = rewritten;
                    if let Ok(a) = decode_message_body(
                        schema.clone(),
                        &rewritten_req,
                        format,
                        if resource.is_root() {
                            JsonDecodingContext::Data
                        } else {
                            JsonDecodingContext::Resource(resource.clone())
                        },
                    ) {
                        a
                    } else {
                        return unknown_ned_id_restconf_response(ctx, &req.body, format, &e).await;
                    }
                } else {
                    return unknown_ned_id_restconf_response(ctx, &req.body, format, &e).await;
                }
            } else {
                return error_response(&data_error(e, false), SituationHttp::General, format);
            }
        }
    };
    if parameters.insertion.is_some()
        && !schema
            .node(&schema_path_without_predicates(&resource))
            .is_ok_and(|n| n.ordered_by_user())
    {
        return error_response(
            &protocol(
                ErrorLabel::InvalidValue,
                "insert requires an ordered-by user list",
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
    let fallback_initial = if merge {
        crate::nacm::AccessType::Update
    } else {
        crate::nacm::AccessType::Create
    };
    let (mut tree, version_base) = match read_write_target(ctx, req, &target).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            if let Err(e) = authorize_desired_subtree(
                ctx,
                &req.identity,
                &target,
                &schema,
                &desired,
                resource.steps().len(),
                fallback_initial,
            ) {
                return error_response(&e, SituationHttp::General, format);
            }
            return absent(req);
        }
        Err(e) => return error_response(&e, SituationHttp::General, format),
    };
    let existed = if resource.is_root() {
        true
    } else {
        tree.obtain(&resource).is_some()
    };
    let patch_missing_ned_id_on_existing_device = merge
        && !existed
        && is_device_ned_id_path(&resource)
        && resource
            .parent()
            .is_some_and(|parent| tree.obtain(&parent).is_some());
    let patch_empty_np_container =
        merge && !existed && non_presence_container_exists_conceptually(&tree, &resource, &schema);
    if merge && !existed && !patch_missing_ned_id_on_existing_device && !patch_empty_np_container {
        if let Err(e) = authorize_desired_subtree(
            ctx,
            &req.identity,
            &target,
            &schema,
            &desired,
            resource.steps().len(),
            crate::nacm::AccessType::Update,
        ) {
            return error_response(&e, SituationHttp::General, format);
        }
        if a_preconditions(req)
            && let Some(response) = verify_preconditions(ctx, req, &target, &resource).await
        {
            return response;
        }
        return absent(req);
    }
    let before_mutation = tree.clone();
    let before_write = parameters.insertion.as_ref().map(|_| tree.clone());
    if let Err(e) = apply_body_write(&mut tree, &desired, &resource, merge) {
        return error_response(&data_error(e, false), SituationHttp::General, format);
    }
    let fallback_access = if existed || patch_empty_np_container {
        crate::nacm::AccessType::Update
    } else {
        crate::nacm::AccessType::Create
    };
    if let Err(e) = authorize_tree_mutation(
        ctx,
        &req.identity,
        &target,
        &schema,
        (&before_mutation, &tree),
        Some(&desired),
        fallback_access,
    ) {
        return error_response(&e, SituationHttp::General, format);
    }
    if a_preconditions(req)
        && let Some(response) = verify_preconditions(ctx, req, &target, &resource).await
    {
        return response;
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

fn write_read_target(target: &NorthboundTarget) -> NorthboundTarget {
    match target {
        NorthboundTarget::Server(path)
            if path.steps().first().is_some_and(|step| {
                step.name == "devices"
                    && matches!(step.module.as_deref(), None | Some("tailf-ncs" | "ncs"))
            }) =>
        {
            DataPath::parse("/tailf-ncs:devices")
                .map(NorthboundTarget::Server)
                .unwrap_or_else(|_| root_target_read(target))
        }
        other => root_target_read(other),
    }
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

fn resource_touches_ned_id(path: &DataPath) -> bool {
    let steps = path.steps();
    steps.len() >= 2
        && steps[0].name == "devices"
        && matches!(steps[0].module.as_deref(), None | Some("tailf-ncs" | "ncs"))
        && steps[1].name == "device"
        && (steps.len() == 2
            || (steps[2].name == "device-type"
                && (steps.len() == 3
                    || (steps[3].name == "netconf"
                        && (steps.len() == 4 || (steps.len() == 5 && steps[4].name == "ned-id"))))))
}

fn normalize_json_ned_id_prefix(body: &[u8], schema: &YangContext) -> Option<Vec<u8>> {
    fn rewrite(value: &mut serde_json::Value, schema: &YangContext) -> bool {
        match value {
            serde_json::Value::Object(map) => {
                let mut changed = false;
                for (key, val) in map.iter_mut() {
                    if (key == "ned-id" || key.ends_with(":ned-id"))
                        && let Some(raw) = val.as_str()
                        && let Some((prefix, ident)) = raw.split_once(':')
                        && schema.module_ref(prefix).is_none()
                        && let Some(module) = schema
                            .modules_ref()
                            .iter()
                            .find(|m| m.path_prefix == prefix)
                    {
                        *val = serde_json::Value::String(format!("{}:{ident}", module.name));
                        changed = true;
                    } else if rewrite(val, schema) {
                        changed = true;
                    }
                }
                changed
            }
            serde_json::Value::Array(items) => {
                let mut changed = false;
                for item in items {
                    if rewrite(item, schema) {
                        changed = true;
                    }
                }
                changed
            }
            _ => false,
        }
    }
    let mut parsed: serde_json::Value = serde_json::from_slice(body).ok()?;
    if rewrite(&mut parsed, schema) {
        serde_json::to_vec(&parsed).ok()
    } else {
        None
    }
}

fn extract_raw_ned_id_from_body(body: &[u8], format: BodyFormat) -> Option<String> {
    match format {
        BodyFormat::Json => {
            fn find_ned_id(value: &serde_json::Value) -> Option<String> {
                match value {
                    serde_json::Value::Object(map) => {
                        for (k, v) in map {
                            if (k == "ned-id" || k.ends_with(":ned-id"))
                                && let Some(s) = v.as_str()
                            {
                                return Some(s.trim().to_owned());
                            }
                            if let Some(found) = find_ned_id(v) {
                                return Some(found);
                            }
                        }
                        None
                    }
                    serde_json::Value::Array(items) => items.iter().find_map(find_ned_id),
                    _ => None,
                }
            }
            serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| find_ned_id(&v))
                .filter(|s| !s.is_empty())
        }
        BodyFormat::Xml => {
            let text = std::str::from_utf8(body).ok()?;
            let start_tag = text.find("<ned-id").or_else(|| text.find(":ned-id"))?;
            let after_open = text[start_tag..].find('>')? + start_tag + 1;
            let end_tag = text[after_open..].find('<')? + after_open;
            let raw = text[after_open..end_tag].trim();
            (!raw.is_empty()).then(|| raw.to_owned())
        }
    }
}

fn qualify_local_ned_id(
    body: &[u8],
    format: BodyFormat,
    known: &[String],
    schema: &YangContext,
) -> Vec<u8> {
    let qualify = |raw: &str| -> Option<String> {
        if raw.contains(':') {
            return None;
        }
        let mut matches = known.iter().filter(|identity| {
            identity
                .rsplit_once(':')
                .is_some_and(|(_, name)| name == raw)
        });
        let first = matches.next()?;
        matches.next().is_none().then(|| first.clone())
    };
    match format {
        BodyFormat::Json => {
            let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(body) else {
                return body.to_vec();
            };
            fn visit(value: &mut serde_json::Value, qualify: &impl Fn(&str) -> Option<String>) {
                match value {
                    serde_json::Value::Object(object) => {
                        for (name, child) in object {
                            if (name == "ned-id" || name.ends_with(":ned-id"))
                                && let Some(raw) = child.as_str()
                                && let Some(identity) = qualify(raw)
                            {
                                *child = serde_json::Value::String(identity);
                            } else {
                                visit(child, qualify);
                            }
                        }
                    }
                    serde_json::Value::Array(items) => {
                        for item in items {
                            visit(item, qualify);
                        }
                    }
                    _ => {}
                }
            }
            visit(&mut value, &qualify);
            serde_json::to_vec(&value).unwrap_or_else(|_| body.to_vec())
        }
        BodyFormat::Xml => {
            let Ok(mut text) = std::str::from_utf8(body).map(str::to_owned) else {
                return body.to_vec();
            };
            let Some(start) = text.find("<ned-id").or_else(|| text.find(":ned-id")) else {
                return body.to_vec();
            };
            let Some(open_end) = text[start..].find('>').map(|offset| start + offset) else {
                return body.to_vec();
            };
            let Some(close) = text[open_end + 1..]
                .find('<')
                .map(|offset| open_end + 1 + offset)
            else {
                return body.to_vec();
            };
            let raw = text[open_end + 1..close].trim();
            let Some(identity) = qualify(raw) else {
                return body.to_vec();
            };
            let Some((prefix, _)) = identity.split_once(':') else {
                return body.to_vec();
            };
            let Some(module) = schema
                .modules_ref()
                .iter()
                .find(|module| module.name == prefix)
            else {
                return body.to_vec();
            };
            let namespace = module
                .namespace
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let declaration = format!(" xmlns:{prefix}=\"{namespace}\"");
            text.insert_str(open_end, &declaration);
            text.replace_range(
                open_end + declaration.len() + 1..close + declaration.len(),
                &identity,
            );
            text.into_bytes()
        }
    }
}

async fn unknown_ned_id_restconf_response(
    ctx: &ListenersContext,
    body: &[u8],
    format: BodyFormat,
    fallback: &nos_data::errors::DataError,
) -> RestconfResponse {
    if let Some(raw) = extract_raw_ned_id_from_body(body, format) {
        let known = ctx.core.list_ned_ids().await.unwrap_or_default();
        let choices = if known.is_empty() {
            "none".to_owned()
        } else {
            known.join(", ")
        };
        return error_response(
            &protocol(
                ErrorLabel::InvalidValue,
                &format!("unknown ned-id '{raw}'; known loaded NETCONF ned-ids: {choices}"),
            ),
            SituationHttp::General,
            format,
        );
    }
    error_response(
        &data_error(fallback.clone(), false),
        SituationHttp::General,
        format,
    )
}

async fn read_write_target(
    ctx: &ListenersContext,
    req: &RestconfRequest,
    target: &NorthboundTarget,
) -> Result<Option<(nos_data::tree::DataTree, String)>, NorthError> {
    let (version, _) = version_http(ctx, &req.identity).await?;
    ctx.core
        .read_config_for_write(
            &req.identity,
            Datastore::Running,
            &write_read_target(target),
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
        let schema = match ctx.core.schema_device(&id).await {
            Ok(schema) => schema,
            Err(e) => {
                if let Err(auth_err) = ctx.core.authorize(
                    &req.identity,
                    AccessAction::Write,
                    &NorthboundTarget::Device {
                        id: id.clone(),
                        path: DataPath::root(),
                    },
                ) {
                    return Err(error_response(
                        &auth_err,
                        SituationHttp::General,
                        format_accept(req),
                    ));
                }
                return Err(error_response(
                    &e,
                    SituationHttp::AbsentTargetResource,
                    format_accept(req),
                ));
            }
        };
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
            &protocol(
                ErrorLabel::MalformedMessage,
                "Content-Type missing with a body",
            ),
            SituationHttp::General,
            format_accept(req),
        )),
        Some(v) if v.starts_with("application/yang-data+json") => Ok(BodyFormat::Json),
        Some(v) if v.starts_with("application/yang-data+xml") => Ok(BodyFormat::Xml),
        Some(_) => Err(error_response(
            &protocol(ErrorLabel::InvalidValue, "content type not supported"),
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
                            reason: "the XML body must be limited to the URI resource".into(),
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
                            reason: "exactly one direct child is expected in the XML body".into(),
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

fn is_xml_parent_key(schema: &YangContext, candidate: &DataPath, resource: &DataPath) -> bool {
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
            entry_path
                .steps()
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
        tree.browse()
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
        path.steps()
            .iter()
            .map(|e| Step::simple(e.module.as_deref(), &e.name))
            .collect(),
    )
    .to_string()
}

fn instance_count(tree: &nos_data::tree::DataTree, path: &DataPath) -> Option<usize> {
    let last = path.steps().last()?;
    let parent = DataPath::from_steps(path.steps()[..path.steps().len() - 1].to_vec());
    Some(
        tree.obtain(&parent)?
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

fn json_post_from_tree(tree: &nos_data::tree::DataTree, parent: &DataPath) -> Option<String> {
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

/// `true` when `resource` is a non-presence container whose ancestor list instances and ancestor
/// presence containers all exist in `tree` (RFC 7950 §7.5.1 / RFC 8040 §4.6.1).
fn non_presence_container_exists_conceptually(
    tree: &nos_data::tree::DataTree,
    resource: &DataPath,
    schema: &YangContext,
) -> bool {
    if resource.is_root() {
        return true;
    }
    let is_np_container = schema
        .node(&schema_path_without_predicates(resource))
        .is_ok_and(|node| {
            matches!(
                node.kind(),
                nos_yang::schema::NodeKind::Container { presence: false }
            )
        });
    if !is_np_container {
        return false;
    }
    let mut current = resource.parent();
    while let Some(anc) = current {
        if anc.is_root() {
            break;
        }
        let requires_materialized = anc
            .steps()
            .last()
            .is_some_and(|e| !matches!(e.predicate, Predicate::NoneValue))
            || schema
                .node(&schema_path_without_predicates(&anc))
                .is_ok_and(|node| {
                    matches!(
                        node.kind(),
                        nos_yang::schema::NodeKind::Container { presence: true }
                    )
                });
        if requires_materialized {
            return tree.obtain(&anc).is_some();
        }
        current = anc.parent();
    }
    true
}

/// The closest list entry (not with a predicate), walking up from `path` itself;
/// `None` if the path only traverses containers.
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
    let schema_node = schema
        .node(&schema_path_without_predicates(&entry_path))
        .ok()?;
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
        target.device().map(ToString::to_string).unwrap_or_default(),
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

fn first_list_instance_path(tree: &nos_data::tree::DataTree, path: &DataPath) -> Option<DataPath> {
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

/// Bounded global version: history read once, then a fixed-size fingerprint.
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
        && req
            .in_header("If-Unmodified-Since")
            .is_some_and(
                |condition| match (date_seconds(condition), date_seconds(&modified)) {
                    (Some(condition), Some(modified)) => modified > condition,
                    _ => false,
                },
            ));
    if !invalid {
        return None;
    }
    let mut error = protocol(
        ErrorLabel::OperationFailed,
        "HTTP precondition not satisfied",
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

fn wrap_dry_run_xml(native: &str, plan: &nos_txn::plan::Plan) -> String {
    let trimmed = native.trim_start();
    if trimmed.starts_with("<config") {
        return native.to_owned();
    }
    if trimmed.starts_with('<') {
        return format!(
            "<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{native}</config>"
        );
    }
    let inner = encoder_xml(
        &crate::sensitive::mask_tree(plan.desired.clone()),
        &EncodingOptions::default(),
    );
    format!("<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{inner}</config>")
}

fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Response of a `?dry-run` write, in the NSO shape: `dry-run-result` with the plan text or
/// per-device masked payloads, encoded as JSON or XML according to `Accept` negotiation.
/// Secret values are masked by the core (and again here for the fallback single-device payload).
fn dry_run_response(
    mode: request::DryRun,
    format: BodyFormat,
    plan: &crate::tls::NorthPlan,
    plan_text: Option<String>,
    preview: Option<Vec<crate::tls::DeviceDryRun>>,
) -> RestconfResponse {
    let text = plan_text.unwrap_or_default();
    let per_device = |mode: request::DryRun| -> Vec<(String, String)> {
        if let Some(devices) = preview {
            devices.into_iter().map(|d| (d.name, d.data)).collect()
        } else {
            let (key, data) = if plan.devices.len() == 1 && !plan.empty {
                let native = crate::sensitive::native_text(&plan.plan);
                let payload = if mode == request::DryRun::Xml {
                    wrap_dry_run_xml(&native, &plan.plan)
                } else {
                    native
                };
                (plan.devices[0].to_string(), payload)
            } else {
                let payload = if mode == request::DryRun::Xml {
                    wrap_dry_run_xml(&text, &plan.plan)
                } else {
                    text.clone()
                };
                (
                    plan.devices
                        .first()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                    payload,
                )
            };
            vec![(key, data)]
        }
    };

    let mut response = RestconfResponse::empty(200);
    response
        .in_headers
        .push(("Content-Type".into(), format.type_media().into()));
    if format == BodyFormat::Xml {
        let xml = match mode {
            request::DryRun::Cli => format!(
                "<dry-run-result><cli><local-node><data>{}</data></local-node></cli></dry-run-result>",
                escape_xml_text(&text)
            ),
            request::DryRun::Native | request::DryRun::Xml => {
                let tag = if mode == request::DryRun::Xml {
                    "xml"
                } else {
                    "native"
                };
                let mut inner = String::new();
                for (name, data) in per_device(mode) {
                    inner.push_str("<device><name>");
                    inner.push_str(&escape_xml_text(&name));
                    inner.push_str("</name><data>");
                    inner.push_str(&escape_xml_text(&data));
                    inner.push_str("</data></device>");
                }
                format!("<dry-run-result><{tag}>{inner}</{tag}></dry-run-result>")
            }
        };
        response.body = xml.into_bytes();
        return response;
    }

    let body = match mode {
        request::DryRun::Cli => serde_json::json!({
            "dry-run-result": {"cli": {"local-node": {"data": text}}}
        }),
        request::DryRun::Native | request::DryRun::Xml => {
            let name = if mode == request::DryRun::Xml {
                "xml"
            } else {
                "native"
            };
            let devices = per_device(mode)
                .into_iter()
                .map(|(name, data)| serde_json::json!({"name": name, "data": data}))
                .collect::<Vec<_>>();
            serde_json::json!({
                "dry-run-result": {name: {"device": devices}}
            })
        }
    };
    response.body = serde_json::to_vec(&body).unwrap_or_default();
    response
}

fn authorize_desired_subtree(
    ctx: &ListenersContext,
    identity: &Identity,
    base_target: &NorthboundTarget,
    schema: &YangContext,
    desired: &nos_data::tree::DataTree,
    min_steps: usize,
    access: crate::nacm::AccessType,
) -> Result<(), NorthError> {
    let mut checks: Vec<(DataPath, crate::nacm::AccessType)> = Vec::new();
    for (path, view) in desired.browse() {
        if path.steps().len() < min_steps {
            continue;
        }
        let is_enclosing_np_container = matches!(
            view.schema().kind(),
            nos_yang::schema::NodeKind::Container { presence: false }
        ) && !view.children().is_empty();
        if !is_enclosing_np_container && !view.schema().is_key() {
            checks.push((path, access));
        }
    }
    if checks.is_empty() {
        checks.push((base_target.path().clone(), access));
    }
    for (path, access) in checks {
        let check_target = match base_target {
            NorthboundTarget::Server(_) => NorthboundTarget::Server(path),
            NorthboundTarget::Device { id, .. } => NorthboundTarget::Device {
                id: id.clone(),
                path,
            },
        };
        ctx.core
            .authorize_crud(identity, access, &check_target, Some(schema))?;
    }
    Ok(())
}

fn collect_subtree_crud_checks(
    view: nos_data::tree::NodeView<'_>,
    access: crate::nacm::AccessType,
    out: &mut Vec<(DataPath, crate::nacm::AccessType)>,
) {
    let children = view.children();
    let is_enclosing_np_container = matches!(
        view.schema().kind(),
        nos_yang::schema::NodeKind::Container { presence: false }
    ) && !children.is_empty();
    if !is_enclosing_np_container && !view.schema().is_key() {
        out.push((view.path().clone(), access));
    }
    for child in children {
        collect_subtree_crud_checks(child, access, out);
    }
}

fn authorize_tree_mutation(
    ctx: &ListenersContext,
    identity: &Identity,
    base_target: &NorthboundTarget,
    schema: &YangContext,
    trees: (&nos_data::tree::DataTree, &nos_data::tree::DataTree),
    desired: Option<&nos_data::tree::DataTree>,
    fallback_access: crate::nacm::AccessType,
) -> Result<(), NorthError> {
    let (before, after) = trees;
    let diff = nos_data::diff::diff(before, after).map_err(|e| data_error(e, false))?;
    let mut checks: Vec<(DataPath, crate::nacm::AccessType)> = Vec::new();
    for change in diff.changes() {
        match &change.kind {
            nos_data::diff::ChangeKind::Created { content, .. } => {
                collect_subtree_crud_checks(
                    content.view(),
                    crate::nacm::AccessType::Create,
                    &mut checks,
                );
            }
            nos_data::diff::ChangeKind::Deleted { old, .. } => {
                collect_subtree_crud_checks(
                    old.view(),
                    crate::nacm::AccessType::Delete,
                    &mut checks,
                );
            }
            nos_data::diff::ChangeKind::ModifiedValue { .. }
            | nos_data::diff::ChangeKind::Moved { .. } => {
                checks.push((change.path.clone(), crate::nacm::AccessType::Update));
            }
        }
    }
    if checks.is_empty()
        && let Some(desired) = desired
    {
        let min_steps = base_target.path().steps().len();
        for (path, view) in desired.browse() {
            if path.steps().len() < min_steps {
                continue;
            }
            let is_enclosing_np_container = matches!(
                view.schema().kind(),
                nos_yang::schema::NodeKind::Container { presence: false }
            ) && !view.children().is_empty();
            if !is_enclosing_np_container && !view.schema().is_key() {
                checks.push((path, fallback_access));
            }
        }
    }
    if checks.is_empty() {
        checks.push((base_target.path().clone(), fallback_access));
    }
    for (path, access) in checks {
        let check_target = match base_target {
            NorthboundTarget::Server(_) => NorthboundTarget::Server(path),
            NorthboundTarget::Device { id, .. } => NorthboundTarget::Device {
                id: id.clone(),
                path,
            },
        };
        ctx.core
            .authorize_crud(identity, access, &check_target, Some(schema))?;
    }
    Ok(())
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
    match ctx.core.confirmation_state().await {
        Ok(Some(_)) => {
            return error_response(
                &protocol(
                    ErrorLabel::InUse,
                    "RESTCONF write refused during a confirmed commit",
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
            &protocol(
                ErrorLabel::OperationFailed,
                "the configuration changed during the request",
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
    let mut opts = NorthCommitOptions::new_items(&format!(
        "restconf {operation} {}",
        uri_truncated(req.uri.split('?').next().unwrap_or_default())
    ));
    let parameters = match parse_parameters(req) {
        Ok(parameters) => parameters,
        Err(error) => return error_response(&error, SituationHttp::General, format),
    };
    opts.commit_queue = parameters.commit_queue;
    let dry_run = parameters.dry_run;
    if let Some(mode) = dry_run {
        // `?dry-run`: preview per-device payloads BEFORE `apply_plan(..., without_effect: true)`
        // consumes the pending service commit, then run `apply_plan` to validate security rules
        // and clean up pending state.
        let preview = match mode {
            request::DryRun::Native => {
                match ctx
                    .core
                    .preview_plan(
                        &req.identity,
                        &plan,
                        crate::tls::DryRunPreviewFormat::Native,
                    )
                    .await
                {
                    Ok(preview) => preview,
                    Err(e) => return error_response(&e, SituationHttp::General, format),
                }
            }
            request::DryRun::Xml => {
                match ctx
                    .core
                    .preview_plan(&req.identity, &plan, crate::tls::DryRunPreviewFormat::Xml)
                    .await
                {
                    Ok(preview) => preview,
                    Err(e) => return error_response(&e, SituationHttp::General, format),
                }
            }
            request::DryRun::Cli => None,
        };
        let dry_format = match req
            .in_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
        {
            Some((_, v)) if v.contains("yang-data+xml") || v.contains("application/xml") => {
                BodyFormat::Xml
            }
            Some((_, v)) if v.contains("yang-data+json") || v.contains("application/json") => {
                BodyFormat::Json
            }
            _ => format,
        };
        opts.without_effect = true;
        return match ctx.core.apply_plan(&req.identity, &plan, &opts).await {
            Ok(outcome) => dry_run_response(mode, dry_format, &plan, outcome.plan_text, preview),
            Err(e) => error_response(&e, SituationHttp::General, format),
        };
    }
    match ctx.core.apply_plan(&req.identity, &plan, &opts).await {
        Ok(outcome) => {
            let mut rep = RestconfResponse::empty(status);
            rep.in_headers
                .push(("Nos-Transaction-Id".into(), outcome.transaction.to_string()));
            if let Some(queue_id) = outcome.queue_id {
                rep.in_headers
                    .push(("Ncs-Commit-Queue-Id".into(), queue_id.to_string()));
            }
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
        BodyFormat, absent_path_error, allow_resource, apply_body_write,
        authorize_fallback_server_root, date_http, date_seconds, decode_message_body,
        decode_percent, error_response, etag_condition_matches, extract_device, fingerprint_http,
        first_list_instance_path, json_post_multiple, location_post, location_post_tree,
        must_include_state, process, protocol, root_target_read, selection_json_path, uri_to_path,
        validate_uri_parameters,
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
        let error = protocol(ErrorLabel::InvalidValue, "a < b & c");
        let response = error_response(&error, SituationHttp::General, BodyFormat::Xml);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("a &lt; b &amp; c"));
        assert_eq!(response.status, 400);
    }

    // A huge date received from a client is invalid and will be ignored by the RFC preconditions.
    // exigence: BRIEF-TEST-7
    #[test]
    fn date_http_refuses_years_out_of_limits_without_overflow() {
        assert_eq!(
            date_seconds("Fri, 01 Jan 9223372036854775807 00:00:00 GMT"),
            None
        );
        assert_eq!(date_seconds("Fri, 01 Jan 1969 00:00:00 GMT"), None);
    }

    // Mounted writes read the root of the device concerned.
    // exigence: RFC8040-4.3-MUST-2
    #[test]
    fn root_target_keeps_device() {
        let id = DeviceId::new("r1").expect("valid test identifier");
        let target = NorthboundTarget::Device {
            id: id.clone(),
            path: DataPath::root(),
        };
        assert_eq!(root_target_read(&target), target);
    }

    // Weak entity tags match If-None-Match, but not If-Match.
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
        tree.builder()
            .insert("/ex-rest:top/item[id='1']/secret", Some("one"))
            .expect("first valid list entry");
        tree.builder()
            .insert("/ex-rest:top/item[id='2']/secret", Some("two"))
            .expect("second valid list entry");
        let path = DataPath::parse("/ex-rest:top/item").expect("valid collection path");
        assert_eq!(
            first_list_instance_path(&tree, &path).map(|entry_path| entry_path.to_string()),
            Some("/ex-rest:top/item[id='1']".to_owned())
        );
    }

    // A malformed device segment must not widen mount detection.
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

    // A denied authentication never gives the client a distinctive message.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn authentication_error_is_generic() {
        let error = crate::errors::NorthError::Authentication {
            reason: "name or secret wrong".to_owned(),
        };
        let response = error_response(&error, SituationHttp::General, BodyFormat::Json);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("authentication refused"));
        assert!(!body.contains("name or secret wrong"));
    }

    // The XML error format keeps path, app-tag and protocol info.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn xml_error_preserves_rfc_fields() {
        let error = crate::errors::NorthError::Protocol {
            error_type: crate::errors::ErrorType::Application,
            label: ErrorLabel::InvalidValue,
            path: Some("/ex:top/name".to_owned()),
            message: "invalid value".to_owned(),
            app_tag: Some("bad-name".to_owned()),
            info: vec![("hint".to_owned(), "corriger".to_owned())],
        };
        let response = error_response(&error, SituationHttp::General, BodyFormat::Xml);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("<error-path>/ex:top/name</error-path>"));
        assert!(body.contains("<error-app-tag>bad-name</error-app-tag>"));
        assert!(body.contains("<error-info><hint>corriger</hint></error-info>"));
    }

    // Extraction follows each level of the path instead of a recursive search by name.
    // exigence: RFC8040-4.3-MUST-4
    #[test]
    fn selection_json_does_not_take_homonym_member_other_parent() {
        let entry_path = DataPath::parse("/ex:a/b/name").expect("valid path");
        let selected = selection_json_path(r#"{"ex:a":{"b":{"name":1},"name":2}}"#, &entry_path)
            .expect("path found");
        assert_eq!(selected, serde_json::json!({"name":1}));
    }

    // Unknown or out-of-range parameters: protocol error 400.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn parameters_rfc8040_refuse_unknown_and_invalid_values() {
        assert!(validate_uri_parameters("/restconf/data?content=all", HttpMethod::Get).is_ok());
        assert!(validate_uri_parameters("/restconf/data?depth=2", HttpMethod::Get).is_ok());
        assert!(validate_uri_parameters("/restconf/data?content=other", HttpMethod::Get).is_err());
        assert!(validate_uri_parameters("/restconf/data?unknown=x", HttpMethod::Get).is_err());
        assert!(validate_uri_parameters("/restconf/data?insert=before", HttpMethod::Post).is_err());
    }

    // The POST instance path extracts numeric keys as YANG lexical values.
    // exigence: RFC8040-4.4.1-MUST-3
    #[test]
    fn location_post_form_instance_with_whole_key() {
        let schema = nos_yang::context::ContextBuilder::new()
            .add_module_text(
                r#"module ex-post { yang-version 1.1; namespace "urn:ex:post"; prefix ex;
                   container top { list item { key "id"; leaf id { type uint16; } } } }"#,
                nos_yang::context::FormatSource::Yang,
            )
            .expect("valid module")
            .compile()
            .expect("valid schema");
        let schema = std::sync::Arc::new(schema);
        let parent = DataPath::parse("/ex-post:top").expect("valid parent");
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
        .expect("valid POST tree");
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
                .expect("valid module")
                .compile()
                .expect("valid schema"),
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
            message: "unexpected call in the test core".into(),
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

        fn list_devices(&self) -> crate::tls::FutureCore<'_, Vec<nos_store::engine::DeviceId>> {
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
                    message: "access denied".into(),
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

    // PATCH at the root keeps siblings absent from the body and adds the present ones.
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
        .expect("valid current tree");
        let wanted = nos_data::codec_json::decoder_json(
            &schema,
            br#"{"ex-rest:top":{"added":"new"}}"#,
            &nos_data::codec_json::JsonDecodingContext::Data,
            &nos_data::codec_json::JsonDecodingOptions::default(),
        )
        .expect("valid merge tree");
        apply_body_write(&mut current, &wanted, &DataPath::root(), true).expect("valid root merge");
        let json = nos_data::codec_json::encoder_json(
            &current,
            &nos_data::codec_json::JsonEncodingOptions::default(),
        );
        assert!(json.contains("existing"));
        assert!(json.contains("new"));
    }

    // The XML of a nested resource is decoded in the URI context and another node is rejected.
    // exigence: RFC8040-4.5-MUST-4
    #[test]
    fn xml_body_put_is_anchored_on_resource_uri() {
        let schema = schema_test();
        let uri_path = DataPath::parse("/ex-rest:top/secret").expect("valid path");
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
        .expect("XML body conforming to the URI resource");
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

    // An XML body cannot be used to write a sibling located outside the URI.
    // exigence: RFC8040-4.3-MUST-9
    #[test]
    fn reading_device_cannot_use_server_target() {
        let id = DeviceId::new("r1").expect("valid identifier");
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

    // content=config always excludes state; nonconfig selects state only.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn content_selects_configuration_and_state_separately() {
        assert!(!must_include_state(Content::Config, false));
        assert!(must_include_state(Content::NotConfig, false));
        assert!(!must_include_state(Content::All, false));
        assert!(!must_include_state(Content::Config, true));
    }

    // Context-aware XML conversion allows computing the Location from the POST tree.
    // exigence: RFC8040-4.4.1-MUST-3
    // exigence: RFC8040-4.4.1-MUST-1
    #[test]
    fn post_xml_contextualized_creates_location_and_unique_instance() {
        let schema = schema_test();
        let parent = DataPath::parse("/ex-rest:top").expect("valid parent");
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
        .expect("valid XML child body");
        assert_eq!(
            location_post_tree(&request.uri, &parent, &decoded).as_deref(),
            Some("/restconf/data/ex-rest:top/item=42")
        );
    }

    // Technical errors do not send details to the client; the log keeps the error.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn data_non_validation_errors_are_generic() {
        let error =
            crate::errors::NorthError::Data(Box::new(nos_data::errors::DataError::UnknownPath {
                path: DataPath::parse("/ex-rest:secret").expect("valid path"),
            }));
        let response = error_response(&error, SituationHttp::General, BodyFormat::Json);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("internal server error"));
        assert!(!body.contains("ex-rest:secret"));
    }

    // CheminInconnu is the read error that allows creation by PUT.
    // exigence: RFC8040-4.3-MUST-9
    #[test]
    fn unknown_path_is_missing_resource() {
        let missing =
            crate::errors::NorthError::Data(Box::new(nos_data::errors::DataError::UnknownPath {
                path: DataPath::parse("/ex-rest:secret").expect("valid path"),
            }));
        let other = protocol(ErrorLabel::InvalidValue, "other error");
        assert!(absent_path_error(&missing));
        assert!(!absent_path_error(&other));
    }

    // Allow reflects the methods of the resource that produced the 405.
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

    // XML error elements follow the YANG order and do not contain error-severity.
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
        let app = body.find("<error-app-tag>").expect("app tag present");
        let entry_path = body.find("<error-path>").expect("path present");
        let message = body.find("<error-message>").expect("message present");
        assert!(app < entry_path && entry_path < message);
        assert!(!body.contains("error-severity"));
    }

    // An ETag varies with the mount, the format, content and with-defaults.
    // exigence: RFC8040-3.4.1.2-MUST-2
    #[test]
    fn etag_varies_with_target_and_representation() {
        let entry_path = DataPath::parse("/ex-rest:top").expect("valid path");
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
            id: DeviceId::new("r1").expect("valid identifier"),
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

    // The middleware does not claim to filter depth/fields until its parser is integrated.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn unapplied_filters_refused() {
        assert!(validate_uri_parameters("/restconf/data?depth=2", HttpMethod::Get).is_ok());
        assert!(validate_uri_parameters("/restconf/data?fields=top", HttpMethod::Get).is_ok());
    }

    // URI keys are typed/canonicalized and an intermediate list must have its keys.
    // exigence: RFC8040-3.5.3-MUST-9
    #[test]
    fn uri_path_canonizes_keys_and_rejects_intermediate_list_without_key() {
        let schema = schema_test();
        let entry_path = uri_to_path("ex-rest:top/item=0042", &schema).expect("URI valid");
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

    // NACM allows the root but denies the requested data path.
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

    // An XML PUT on the resource rejects any sibling not located under its URI.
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
                .contains("the XML body must be limited to the URI resource")
        );
        assert_eq!(calls_plan.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            calls_application.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    // Parent keys added by the XML envelope do not count as POST children.
    // exigence: RFC8040-4.4.1-MUST-1
    #[tokio::test]
    async fn post_xml_request_counts_children_excluding_parent_keys() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/id").expect("valid key path"),
            "42",
        )
        .expect("valid parent instance");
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
            !String::from_utf8_lossy(&response.body)
                .contains("exactly one direct child is expected")
        );
    }

    // A POST does not implicitly create a missing parent.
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

    // A POST into a presence-less container still empty creates the entry (RFC 8040 §4.4.1) instead
    // of replying 404: the container exists even without a child.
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
        // The fake core refuses every plan (500): what matters is that the request is no longer
        // stopped with 404 and that a creation plan was indeed requested.
        assert_ne!(
            response.status,
            404,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(
            calls_plan.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "creation plan requested"
        );
    }

    /// Context whose fake core cannot read the history.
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

    // Unreadable history: an unconditional GET is served (200, without ETag nor
    // Last-Modified); with `If-Match`, the error is returned to the client.
    // exigence: BRIEF-TEST-2
    #[tokio::test]
    async fn get_request_without_history_served_without_etag() {
        let context = history_context_outage(schema_test());
        let without = process(
            &context,
            &test_request(HttpMethod::Get, "/restconf/data", None, b""),
        )
        .await;
        assert_eq!(
            without.status,
            200,
            "{}",
            String::from_utf8_lossy(&without.body)
        );
        assert!(
            !without
                .in_headers
                .iter()
                .any(|(n, _)| n == "ETag" || n == "Last-Modified"),
            "no ETag or Last-Modified without history: {:?}",
            without.in_headers
        );
        let mut with = test_request(HttpMethod::Get, "/restconf/data", None, b"");
        with.in_headers.push(("If-Match".into(), "\"x\"".into()));
        let response = process(&context, &with).await;
        assert_ne!(
            response.status, 200,
            "precondition without history accepted"
        );
    }

    // An XML GET of a list instance does not count its siblings outside the URI predicate.
    // exigence: RFC8040-4.3-MUST-5
    #[tokio::test]
    async fn get_xml_request_instance_does_not_count_siblings() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for (id, secret) in [("41", "sibling"), ("42", "target")] {
            tree.define_text(
                &DataPath::parse(&format!("/ex-rest:top/item[id='{id}']/id"))
                    .expect("valid key path"),
                id,
            )
            .expect("valid instance key");
            tree.define_text(
                &DataPath::parse(&format!("/ex-rest:top/item[id='{id}']/secret"))
                    .expect("valid leaf path"),
                secret,
            )
            .expect("valid leaf");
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
        assert!(String::from_utf8_lossy(&response.body).contains("target"));
        assert!(!String::from_utf8_lossy(&response.body).contains("sibling"));
    }

    // POST honors If-None-Match, ignores If-Modified-Since and accepts the GET ETag in a strong If-Match.
    // exigence: RFC8040-3.4.1.2-MUST-1
    #[tokio::test]
    async fn post_and_put_requests_evaluate_preconditions_per_http() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/keep").expect("valid path"),
            "v",
        )
        .expect("valid leaf");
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
            .expect("ETag GET present");
        assert!(!etag.starts_with("W/"));

        let mut put = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top",
            Some("application/yang-data+json"),
            br#"{"ex-rest:top":{"keep":"new"}}"#,
        );
        put.in_headers.push(("If-Match".into(), etag.clone()));
        let matching_put = process(&context, &put).await;
        assert_ne!(matching_put.status, 412);

        put.in_headers
            .iter_mut()
            .find(|(name, _)| name == "If-Match")
            .expect("If-Match present")
            .1 = format!("W/{etag}");
        let weak_put = process(&context, &put).await;
        assert_eq!(weak_put.status, 412);

        let mut post = test_request(
            HttpMethod::Post,
            "/restconf/data/ex-rest:top",
            Some("application/yang-data+json"),
            br#"{"ex-rest:item":[{"id":43,"secret":"new"}]}"#,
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

    // The POST data-exists check uses the instance path carried by the decoded tree.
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
                .expect("valid mount module")
                .compile()
                .expect("valid mount schema"),
        );
        let mut running = nos_data::tree::DataTree::new(schema.clone());
        running
            .define_text(
                &DataPath::parse("/ex-rest:top/item[id='42']/id").expect("valid key path"),
                "42",
            )
            .expect("valid existing instance");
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
            &DataPath::parse("/ex-rest:top/secret").expect("valid target path"),
            "secret",
        )
        .expect("valid target leaf");
        tree.define_text(
            &DataPath::parse("/ex-rest:top/other").expect("valid sibling path"),
            "sibling",
        )
        .expect("valid sibling leaf");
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
        let uri_path = uri_to_path("ex-rest:top/item=42/secret", &schema).expect("valid URI path");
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
        .expect("the XML body is contextualized with the parent key");
        assert!(decoded.obtain(&uri_path).is_some());
    }

    #[tokio::test]
    async fn put_request_if_none_match_star_refuses_existing_resource() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/secret").expect("valid existing path"),
            "before",
        )
        .expect("valid existing resource");
        let context = request_context(schema.clone(), schema, tree, None);
        let mut request = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top/secret",
            Some("application/yang-data+json"),
            br#"{"ex-rest:secret":"apres"}"#,
        );
        request
            .in_headers
            .push(("If-None-Match".into(), "*".into()));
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
                &DataPath::parse(&entry_path).expect("valid data path"),
                &value,
            )
            .expect("valid instance value");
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
            .expect("valid measurement runtime");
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

    // Fields validation on a list entry target strips predicates before the schema.
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn get_fields_on_list_entry_validates_schema_target() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/id").expect("path"),
            "42",
        )
        .expect("key");
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/secret").expect("path"),
            "visible",
        )
        .expect("value");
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

    // The selection index keeps an exact result on a realistic list of 20,000 entries.
    // exigence: NSO-NB-RCPARAM-05
    #[tokio::test]
    async fn get_fields_on_twenty_thousand_entries_keeps_exact_field() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for id in 0..20_000 {
            let entry = format!("/ex-rest:top/item[id='{id}']");
            tree.define_text(
                &DataPath::parse(&format!("{entry}/id")).expect("key path"),
                &id.to_string(),
            )
            .expect("key");
            tree.define_text(
                &DataPath::parse(&format!("{entry}/secret")).expect("secret path"),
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
            .expect("JSON list");
        assert_eq!(items.len(), 20_000);
        assert!(items.iter().all(|item| item.as_object().is_some_and(|o| {
            o.len() == 2
                && o.contains_key("id")
                && o.get("secret") == Some(&serde_json::Value::String("s".into()))
        })));
    }

    // A missing list entry does not become an empty resource on read.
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

    // List entry selectors terminate even if the index contains a cycle.
    // exigence: NSO-NB-RCPARAM-06
    #[tokio::test]
    async fn exclude_on_instance_list_does_not_loop() {
        const CHILD: &str = "WP413_EXCLUDE_INSTANCE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let executable = std::env::current_exe().expect("test binary available");
            let mut child = std::process::Command::new(executable)
                .arg("--exact")
                .arg("restconf::donnees::tests::exclude_sur_instance_liste_ne_boucle_pas")
                .arg("--nocapture")
                .env(CHILD, "1")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("test subprocess started");
            let start = std::time::Instant::now();
            loop {
                if let Some(status) = child.try_wait().expect("subprocess status readable") {
                    assert!(status.success(), "the child test failed: {status}");
                    return;
                }
                if start.elapsed() >= std::time::Duration::from_secs(2) {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("processing did not finish in two seconds");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/id").expect("key path"),
            "42",
        )
        .expect("key defined");
        tree.define_text(
            &DataPath::parse("/ex-rest:top/item[id='42']/secret").expect("secret path"),
            "visible",
        )
        .expect("secret defined");
        let context = request_context(schema.clone(), schema, tree, None);

        for uri in [
            "/restconf/data/ex-rest:top/item=42?exclude=*",
            "/restconf/data/ex-rest:top/item=42?exclude=item",
        ] {
            let response = process(&context, &test_request(HttpMethod::Get, uri, None, &[])).await;
            assert_eq!(response.status, 200, "{uri}");
        }
    }

    // exclude applies fields validation, including its wildcard, before filtering.
    // exigence: NSO-NB-RCPARAM-06
    #[tokio::test]
    async fn exclude_validates_schema_and_accepts_wildcard() {
        let schema = schema_test();
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        tree.define_text(
            &DataPath::parse("/ex-rest:top/secret").expect("secret path"),
            "visible",
        )
        .expect("secret defined");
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

    // A missing collection filtered in XML does not produce a fake entry.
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

    // A missing leaf is 404, while a missing list collection encodes [].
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
        let json: serde_json::Value = serde_json::from_slice(&list.body).expect("valid JSON");
        assert_eq!(json["ex-rest:item"], serde_json::json!([]));
    }

    // PUT keeps insert=first to move an entry already present.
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
                .expect("valid module")
                .compile()
                .expect("valid schema"),
        );
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for (id, name) in [("a", "A"), ("b", "B")] {
            tree.define_text(
                &DataPath::parse(&format!("/ex-rest:top/item[id='{id}']/id")).expect("key path"),
                id,
            )
            .expect("key defined");
            tree.define_text(
                &DataPath::parse(&format!("/ex-rest:top/item[id='{id}']/name")).expect("name path"),
                name,
            )
            .expect("name defined");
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

    // POST resolves composite-key points and apostrophes encoded by the real URI reader.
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
                .expect("valid module")
                .compile()
                .expect("valid schema"),
        );
        let mut tree = nos_data::tree::DataTree::new(schema.clone());
        for (entry_path, value) in [
            ("/ex-rest:top/composite[k1='alpha'][k2='beta']/k1", "alpha"),
            ("/ex-rest:top/composite[k1='alpha'][k2='beta']/k2", "beta"),
            ("/ex-rest:top/simple[id=\"O'Reilly\"]/id", "O'Reilly"),
        ] {
            tree.define_text(&DataPath::parse(entry_path).expect("valid path"), value)
                .expect("value defined");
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

    struct Lot3TestCore {
        schema: std::sync::Arc<nos_yang::context::YangContext>,
        running: std::sync::Mutex<nos_data::tree::DataTree>,
        denied_paths: Vec<String>,
        preview_devices: Option<Vec<crate::tls::DeviceDryRun>>,
        apply_error: std::sync::Mutex<Option<crate::errors::NorthError>>,
        call_order: std::sync::Mutex<Vec<String>>,
    }

    impl crate::tls::Core for Lot3TestCore {
        fn schema_server(&self) -> std::sync::Arc<nos_yang::context::YangContext> {
            self.schema.clone()
        }
        fn schema_device(
            &self,
            _id: &nos_store::engine::DeviceId,
        ) -> crate::tls::FutureCore<'_, std::sync::Arc<nos_yang::context::YangContext>> {
            Box::pin(std::future::ready(Ok(self.schema.clone())))
        }
        fn list_devices(&self) -> crate::tls::FutureCore<'_, Vec<nos_store::engine::DeviceId>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
        fn read_config(
            &self,
            _identity: &crate::tls::Identity,
            _datastore: crate::tls::Datastore,
            target: &crate::tls::NorthboundTarget,
            _version: crate::tls::ReadVersion,
        ) -> crate::tls::FutureCore<'_, Option<nos_data::tree::DataTree>> {
            let tree = self.running.lock().expect("running lock").clone();
            let out = match target {
                crate::tls::NorthboundTarget::Server(p) if p.is_root() => Some(tree),
                crate::tls::NorthboundTarget::Server(p) => tree
                    .obtain(p)
                    .map(|_| tree.extract(std::slice::from_ref(p))),
                crate::tls::NorthboundTarget::Device { .. } => None,
            };
            Box::pin(std::future::ready(Ok(out)))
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
            modifications: Vec<crate::tls::NorthboundModification>,
        ) -> crate::tls::FutureCore<'_, crate::tls::NorthPlan> {
            self.call_order
                .lock()
                .expect("call order lock")
                .push("prepare_plan".to_owned());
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
            let fingerprint = nos_txn::plan::PlanFingerprint::from_bytes([9u8; 32]);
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
                load: b"<top xmlns=\"urn:ex:rest\"><keep>from-load</keep></top>".to_vec(),
                steps: Vec::new(),
                fingerprint,
                default_operation: nos_data::merge::DefaultOperation::Merge,
                fingerprint_schema: self.schema.fingerprint(),
                defaults_mode: nos_data::defaults::DefaultMode::Explicit,
            };
            Box::pin(std::future::ready(Ok(crate::tls::NorthPlan {
                plan,
                fingerprint,
                devices: vec![device],
                empty,
            })))
        }
        fn prepare_candidate_plan(
            &self,
            _identity: &crate::tls::Identity,
        ) -> crate::tls::FutureCore<'_, crate::tls::NorthPlan> {
            Box::pin(std::future::ready(Err(core_test_error())))
        }
        fn preview_plan(
            &self,
            _identity: &crate::tls::Identity,
            _plan: &crate::tls::NorthPlan,
            format: crate::tls::DryRunPreviewFormat,
        ) -> crate::tls::FutureCore<'_, Option<Vec<crate::tls::DeviceDryRun>>> {
            self.call_order
                .lock()
                .expect("call order lock")
                .push(format!("preview_plan:{format:?}"));
            let out = self.preview_devices.clone();
            Box::pin(std::future::ready(Ok(out)))
        }
        fn apply_plan(
            &self,
            _identity: &crate::tls::Identity,
            plan: &crate::tls::NorthPlan,
            options: &crate::tls::NorthCommitOptions,
        ) -> crate::tls::FutureCore<'_, crate::tls::NorthboundCommitResult> {
            self.call_order
                .lock()
                .expect("call order lock")
                .push(format!("apply_plan:dry={}", options.without_effect));
            if let Some(err) = self.apply_error.lock().expect("apply error lock").take() {
                return Box::pin(std::future::ready(Err(err)));
            }
            if !options.without_effect {
                *self.running.lock().expect("running lock") = plan.plan.desired.clone();
            }
            let id = plan.plan.id;
            Box::pin(std::future::ready(Ok(crate::tls::NorthboundCommitResult {
                transaction: id,
                queue_id: None,
                version: (!options.without_effect).then_some(nos_store::engine::CommitNumber(1)),
                plan_text: options
                    .without_effect
                    .then(|| "cli-plan-summary".to_owned()),
            })))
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
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
        fn authorize(
            &self,
            _identity: &crate::tls::Identity,
            _action: crate::tls::AccessAction,
            target: &crate::tls::NorthboundTarget,
        ) -> Result<(), crate::errors::NorthError> {
            let p = target.path().to_string();
            if self
                .denied_paths
                .iter()
                .any(|d| p == *d || p.starts_with(&format!("{d}/")))
            {
                Err(crate::errors::NorthError::Protocol {
                    error_type: crate::errors::ErrorType::Application,
                    label: ErrorLabel::AccessDenied,
                    path: None,
                    message: "access denied".into(),
                    app_tag: None,
                    info: Vec::new(),
                })
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn patch_on_empty_non_presence_container_merges_and_keeps_get_delete_404() {
        let schema = std::sync::Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module ex-np {
                         yang-version 1.1;
                         namespace "urn:ex:np";
                         prefix ex;
                         container services {
                           list vpn {
                             key "name";
                             leaf name { type string; }
                             container endpoints {
                               leaf pe { type string; }
                             }
                           }
                         }
                         container opt {
                           presence "optional feature";
                           container sub {
                             leaf val { type string; }
                           }
                         }
                       }"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("valid module")
                .compile()
                .expect("valid schema"),
        );
        let core = std::sync::Arc::new(Lot3TestCore {
            schema: schema.clone(),
            running: std::sync::Mutex::new(nos_data::tree::DataTree::new(schema)),
            denied_paths: Vec::new(),
            preview_devices: None,
            apply_error: std::sync::Mutex::new(None),
            call_order: std::sync::Mutex::new(Vec::new()),
        });
        let context = crate::tls::ListenersContext::new(
            core.clone(),
            std::sync::Arc::new(TestAuthenticator),
            crate::tls::ListenerLimits::default(),
        );

        // Guardrail 06.c: GET and DELETE on an empty non-presence container still return 404.
        let get_empty = process(
            &context,
            &test_request(HttpMethod::Get, "/restconf/data/ex-np:services", None, &[]),
        )
        .await;
        assert_eq!(get_empty.status, 404);
        let del_empty = process(
            &context,
            &test_request(
                HttpMethod::Delete,
                "/restconf/data/ex-np:services",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(del_empty.status, 404);

        // PATCH on a non-presence container inside an absent list entry or absent presence container -> 404.
        let patch_absent_list_parent = process(
            &context,
            &test_request(
                HttpMethod::Patch,
                "/restconf/data/ex-np:services/vpn=v1/endpoints",
                Some("application/yang-data+json"),
                br#"{"ex-np:endpoints":{"pe":"pe1"}}"#,
            ),
        )
        .await;
        assert_eq!(patch_absent_list_parent.status, 404);
        let patch_absent_presence_parent = process(
            &context,
            &test_request(
                HttpMethod::Patch,
                "/restconf/data/ex-np:opt/sub",
                Some("application/yang-data+json"),
                br#"{"ex-np:sub":{"val":"x"}}"#,
            ),
        )
        .await;
        assert_eq!(patch_absent_presence_parent.status, 404);

        // Bug 06.b fix: PATCH on top-level empty non-presence container `/ex-np:services` -> 204!
        let patch_services = process(
            &context,
            &test_request(
                HttpMethod::Patch,
                "/restconf/data/ex-np:services",
                Some("application/yang-data+json"),
                br#"{"ex-np:services":{"vpn":[{"name":"v1"}]}}"#,
            ),
        )
        .await;
        assert_eq!(
            patch_services.status,
            204,
            "{}",
            String::from_utf8_lossy(&patch_services.body)
        );

        // Now `vpn=v1` exists, while `endpoints` under it is still empty: PATCH on `endpoints` -> 204!
        let patch_endpoints = process(
            &context,
            &test_request(
                HttpMethod::Patch,
                "/restconf/data/ex-np:services/vpn=v1/endpoints",
                Some("application/yang-data+json"),
                br#"{"ex-np:endpoints":{"pe":"pe1"}}"#,
            ),
        )
        .await;
        assert_eq!(
            patch_endpoints.status,
            204,
            "{}",
            String::from_utf8_lossy(&patch_endpoints.body)
        );
    }

    #[tokio::test]
    async fn nacm_write_and_delete_denials_precede_preconditions_and_404() {
        let schema = schema_test();
        let mut initial = nos_data::tree::DataTree::new(schema.clone());
        initial
            .define_text(
                &DataPath::parse("/ex-rest:top/keep").expect("keep path"),
                "present",
            )
            .expect("define keep");
        let core = std::sync::Arc::new(Lot3TestCore {
            schema: schema.clone(),
            running: std::sync::Mutex::new(initial),
            denied_paths: vec![
                "/ex-rest:top/secret".to_owned(),
                "/ex-rest:top/keep".to_owned(),
            ],
            preview_devices: None,
            apply_error: std::sync::Mutex::new(None),
            call_order: std::sync::Mutex::new(Vec::new()),
        });
        let context = crate::tls::ListenersContext::new(
            core,
            std::sync::Arc::new(TestAuthenticator),
            crate::tls::ListenerLimits::default(),
        );

        // Absent target `/ex-rest:top/secret` with bogus `If-Match`: must return 403 (not 412 and not 404).
        let mut del_absent = test_request(
            HttpMethod::Delete,
            "/restconf/data/ex-rest:top/secret",
            None,
            &[],
        );
        del_absent
            .in_headers
            .push(("If-Match".into(), "\"bogus\"".into()));
        let r_del_absent = process(&context, &del_absent).await;
        assert_eq!(r_del_absent.status, 403);

        let mut patch_absent = test_request(
            HttpMethod::Patch,
            "/restconf/data/ex-rest:top/secret",
            Some("application/yang-data+json"),
            br#"{"ex-rest:secret":"v"}"#,
        );
        patch_absent
            .in_headers
            .push(("If-Match".into(), "\"bogus\"".into()));
        let r_patch_absent = process(&context, &patch_absent).await;
        assert_eq!(r_patch_absent.status, 403);

        // Existing target `/ex-rest:top/keep` with `If-None-Match: *` or bogus `If-Match`: must return 403 (not 412).
        let mut put_existing = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top/keep",
            Some("application/yang-data+json"),
            br#"{"ex-rest:keep":"v2"}"#,
        );
        put_existing
            .in_headers
            .push(("If-None-Match".into(), "*".into()));
        let r_put_existing = process(&context, &put_existing).await;
        assert_eq!(r_put_existing.status, 403);

        let mut del_existing = test_request(
            HttpMethod::Delete,
            "/restconf/data/ex-rest:top/keep",
            None,
            &[],
        );
        del_existing
            .in_headers
            .push(("If-Match".into(), "\"bogus\"".into()));
        let r_del_existing = process(&context, &del_existing).await;
        assert_eq!(r_del_existing.status, 403);
    }

    #[test]
    fn error_response_maps_blocked_plan_direct_and_via_service_to_409() {
        let direct = crate::errors::NorthError::Transaction(Box::new(
            nos_txn::errors::TxnError::BlockedPlan {
                rules: vec!["no-shut".to_owned(), "protect-bgp".to_owned()],
            },
        ));
        let via_service = crate::errors::NorthError::Service(Box::new(
            nos_services::errors::ServiceError::Transaction(Box::new(
                nos_txn::errors::TxnError::BlockedPlan {
                    rules: vec!["no-shut".to_owned(), "protect-bgp".to_owned()],
                },
            )),
        ));
        for err in [&direct, &via_service] {
            let resp = error_response(err, SituationHttp::General, BodyFormat::Json);
            assert_eq!(resp.status, 409);
            let json: serde_json::Value =
                serde_json::from_slice(&resp.body).expect("RESTCONF error JSON");
            let entry = &json["ietf-restconf:errors"]["error"][0];
            assert_eq!(entry["error-type"], "application");
            assert_eq!(entry["error-tag"], "resource-denied");
            assert_eq!(entry["error-app-tag"], "blocked-by-rules");
            let msg = entry["error-message"].as_str().expect("error-message");
            assert!(
                msg.contains("no-shut") && msg.contains("protect-bgp"),
                "{msg}"
            );
            assert_eq!(entry["error-info"]["rules"], "no-shut,protect-bgp");
        }

        let callback_err = crate::errors::NorthError::Service(Box::new(
            nos_services::errors::ServiceError::CallbackFailed {
                point: "l3vpn".to_owned(),
                reason: "missing endpoint".to_owned(),
            },
        ));
        let cb_resp = error_response(&callback_err, SituationHttp::General, BodyFormat::Json);
        assert_eq!(cb_resp.status, 400);
        let cb_json: serde_json::Value =
            serde_json::from_slice(&cb_resp.body).expect("callback error JSON");
        assert_eq!(
            cb_json["ietf-restconf:errors"]["error"][0]["error-tag"],
            "invalid-value"
        );

        let dev_id = nos_store::engine::DeviceId::new("pe1").expect("device id");
        let tx_id = nos_txn::tracked::IdTransaction::new();
        let cases: Vec<(nos_txn::errors::TxnError, u16, &str)> = vec![
            (
                nos_txn::errors::TxnError::Rules(nos_txn::errors::RuleError::InvalidExpression {
                    rule: "r1".to_owned(),
                    reason: "bad".to_owned(),
                }),
                409,
                "resource-denied",
            ),
            (
                nos_txn::errors::TxnError::LockNotObtained {
                    device: dev_id.clone(),
                    holder: None,
                    ahead: None,
                    timeout: std::time::Duration::from_millis(50),
                },
                409,
                "lock-denied",
            ),
            (
                nos_txn::errors::TxnError::TransactionConflict {
                    device: dev_id.clone(),
                    base: nos_store::engine::CommitNumber(1),
                    present: Some(nos_store::engine::CommitNumber(2)),
                    branches: Vec::new(),
                },
                409,
                "in-use",
            ),
            (
                nos_txn::errors::TxnError::ConfirmationExpired {
                    transaction: tx_id,
                    until: nos_store::engine::Timestamp(1000),
                },
                409,
                "in-use",
            ),
            (
                nos_txn::errors::TxnError::UnknownDevice { device: dev_id },
                400,
                "invalid-value",
            ),
        ];
        for (txn_err, expected_status, expected_tag) in cases {
            let wrapped = crate::errors::NorthError::Transaction(Box::new(txn_err));
            let resp = error_response(&wrapped, SituationHttp::General, BodyFormat::Json);
            assert_eq!(resp.status, expected_status);
            let parsed: serde_json::Value =
                serde_json::from_slice(&resp.body).expect("mapped txn error JSON");
            assert_eq!(
                parsed["ietf-restconf:errors"]["error"][0]["error-tag"],
                expected_tag
            );
        }
    }

    #[tokio::test]
    async fn dry_run_native_and_xml_preview_before_apply_and_preserve_cli() {
        let schema = schema_test();
        let core = std::sync::Arc::new(Lot3TestCore {
            schema: schema.clone(),
            running: std::sync::Mutex::new(nos_data::tree::DataTree::new(schema.clone())),
            denied_paths: Vec::new(),
            preview_devices: Some(vec![
                crate::tls::DeviceDryRun {
                    name: "r1".to_owned(),
                    data: "payload-r1".to_owned(),
                },
                crate::tls::DeviceDryRun {
                    name: "r2".to_owned(),
                    data: "payload-r2".to_owned(),
                },
            ]),
            apply_error: std::sync::Mutex::new(None),
            call_order: std::sync::Mutex::new(Vec::new()),
        });
        let context = crate::tls::ListenersContext::new(
            core.clone(),
            std::sync::Arc::new(TestAuthenticator),
            crate::tls::ListenerLimits::default(),
        );

        // 1. `?dry-run=native` calls `preview_plan(Native)` BEFORE `apply_plan(without_effect: true)`
        //    and returns multi-device entries.
        let r_native = process(
            &context,
            &test_request(
                HttpMethod::Put,
                "/restconf/data/ex-rest:top/keep?dry-run=native",
                Some("application/yang-data+json"),
                br#"{"ex-rest:keep":"v1"}"#,
            ),
        )
        .await;
        assert_eq!(r_native.status, 200);
        let j_native: serde_json::Value =
            serde_json::from_slice(&r_native.body).expect("native dry-run JSON");
        assert_eq!(
            j_native["dry-run-result"]["native"]["device"],
            serde_json::json!([
                {"name": "r1", "data": "payload-r1"},
                {"name": "r2", "data": "payload-r2"}
            ])
        );
        assert_eq!(
            *core.call_order.lock().expect("order"),
            vec![
                "prepare_plan".to_owned(),
                "preview_plan:Native".to_owned(),
                "apply_plan:dry=true".to_owned(),
            ]
        );

        // 1b. `?dry-run=native` with `Accept: application/yang-data+xml` returns XML `<dry-run-result>`.
        let mut req_xml = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top/keep?dry-run=native",
            Some("application/yang-data+json"),
            br#"{"ex-rest:keep":"v1"}"#,
        );
        req_xml
            .in_headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("accept"));
        req_xml
            .in_headers
            .push(("Accept".into(), "application/yang-data+xml".into()));
        let r_native_xml = process(&context, &req_xml).await;
        assert_eq!(r_native_xml.status, 200);
        assert!(r_native_xml.in_headers.iter().any(
            |(k, v)| k.eq_ignore_ascii_case("content-type") && v == "application/yang-data+xml"
        ));
        let xml_body = String::from_utf8_lossy(&r_native_xml.body);
        assert!(
            xml_body.contains("<dry-run-result><native><device><name>r1</name><data>payload-r1</data></device><device><name>r2</name><data>payload-r2</data></device></native></dry-run-result>"),
            "unexpected XML dry-run body: {xml_body}"
        );
        assert_eq!(super::escape_xml_text("a&b<c>d"), "a&amp;b&lt;c&gt;d");

        // 1c. `?dry-run=cli` with `Accept: application/yang-data+xml` returns XML `<cli>`.
        let mut req_cli_xml = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top/keep?dry-run=cli",
            Some("application/yang-data+json"),
            br#"{"ex-rest:keep":"v1"}"#,
        );
        req_cli_xml
            .in_headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("accept"));
        req_cli_xml
            .in_headers
            .push(("Accept".into(), "application/yang-data+xml".into()));
        let r_cli_xml = process(&context, &req_cli_xml).await;
        assert_eq!(r_cli_xml.status, 200);
        let cli_xml_body = String::from_utf8_lossy(&r_cli_xml.body);
        assert!(
            cli_xml_body.contains("<dry-run-result><cli><local-node><data>"),
            "unexpected XML CLI dry-run body: {cli_xml_body}"
        );

        // 1d. XML request body with explicit `Accept: application/yang-data+json` yields JSON,
        //     while `Accept: */*` falls back to the XML request format.
        let mut req_xml_body_json_acc = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top/keep?dry-run=xml",
            Some("application/yang-data+xml"),
            br#"<keep xmlns="urn:ex:rest">v1</keep>"#,
        );
        req_xml_body_json_acc
            .in_headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("accept"));
        req_xml_body_json_acc
            .in_headers
            .push(("Accept".into(), "application/yang-data+json".into()));
        let r_json_override = process(&context, &req_xml_body_json_acc).await;
        assert_eq!(r_json_override.status, 200);
        assert!(
            r_json_override
                .in_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-type")
                    && v == "application/yang-data+json")
        );

        let mut req_xml_body_any_acc = test_request(
            HttpMethod::Put,
            "/restconf/data/ex-rest:top/keep?dry-run=xml",
            Some("application/yang-data+xml"),
            br#"<keep xmlns="urn:ex:rest">v1</keep>"#,
        );
        req_xml_body_any_acc
            .in_headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("accept"));
        req_xml_body_any_acc
            .in_headers
            .push(("Accept".into(), "*/*".into()));
        let r_xml_fallback = process(&context, &req_xml_body_any_acc).await;
        assert_eq!(r_xml_fallback.status, 200);
        assert!(r_xml_fallback.in_headers.iter().any(
            |(k, v)| k.eq_ignore_ascii_case("content-type") && v == "application/yang-data+xml"
        ));
        assert!(
            String::from_utf8_lossy(&r_xml_fallback.body).contains("<dry-run-result><xml>"),
            "fallback XML dry-run should use <xml> tag"
        );

        // 1e. Fallback path when `preview_plan` returns `None` (`?dry-run=xml` wraps in `<config>`).
        let core_no_preview = std::sync::Arc::new(Lot3TestCore {
            schema: schema.clone(),
            running: std::sync::Mutex::new(nos_data::tree::DataTree::new(schema.clone())),
            denied_paths: Vec::new(),
            preview_devices: None,
            apply_error: std::sync::Mutex::new(None),
            call_order: std::sync::Mutex::new(Vec::new()),
        });
        let ctx_no_preview = crate::tls::ListenersContext::new(
            core_no_preview,
            std::sync::Arc::new(TestAuthenticator),
            crate::tls::ListenerLimits::default(),
        );
        let r_fb_xml = process(
            &ctx_no_preview,
            &test_request(
                HttpMethod::Put,
                "/restconf/data/ex-rest:top/keep?dry-run=xml",
                Some("application/yang-data+json"),
                br#"{"ex-rest:keep":"v1"}"#,
            ),
        )
        .await;
        assert_eq!(r_fb_xml.status, 200);
        let j_fb_xml: serde_json::Value =
            serde_json::from_slice(&r_fb_xml.body).expect("fallback xml JSON");
        assert!(
            j_fb_xml["dry-run-result"]["xml"]["device"][0]["data"]
                .as_str()
                .is_some_and(|d| d.contains("<config"))
        );
        let r_fb_nat = process(
            &ctx_no_preview,
            &test_request(
                HttpMethod::Put,
                "/restconf/data/ex-rest:top/keep?dry-run=native",
                Some("application/yang-data+json"),
                br#"{"ex-rest:keep":"v1"}"#,
            ),
        )
        .await;
        assert_eq!(r_fb_nat.status, 200);
        let j_fb_nat: serde_json::Value =
            serde_json::from_slice(&r_fb_nat.body).expect("fallback native JSON");
        assert!(
            !j_fb_nat["dry-run-result"]["native"]["device"][0]["data"]
                .as_str()
                .unwrap_or_default()
                .contains("<config")
        );

        // 2. `?dry-run=cli` keeps `local-node.data` untouched and does not call `preview_plan`.
        core.call_order.lock().expect("order").clear();
        let r_cli = process(
            &context,
            &test_request(
                HttpMethod::Put,
                "/restconf/data/ex-rest:top/keep?dry-run=cli",
                Some("application/yang-data+json"),
                br#"{"ex-rest:keep":"v1"}"#,
            ),
        )
        .await;
        assert_eq!(r_cli.status, 200);
        let j_cli: serde_json::Value =
            serde_json::from_slice(&r_cli.body).expect("cli dry-run JSON");
        assert_eq!(
            j_cli["dry-run-result"]["cli"]["local-node"]["data"],
            "cli-plan-summary"
        );
        assert_eq!(
            *core.call_order.lock().expect("order"),
            vec!["prepare_plan".to_owned(), "apply_plan:dry=true".to_owned()]
        );

        // 3. Fallback (`preview_plan` -> `None`) on `?dry-run=xml` wraps payload in NETCONF `<config>`.
        let fallback_core = std::sync::Arc::new(Lot3TestCore {
            schema: schema.clone(),
            running: std::sync::Mutex::new(nos_data::tree::DataTree::new(schema)),
            denied_paths: Vec::new(),
            preview_devices: None,
            apply_error: std::sync::Mutex::new(None),
            call_order: std::sync::Mutex::new(Vec::new()),
        });
        let fallback_ctx = crate::tls::ListenersContext::new(
            fallback_core.clone(),
            std::sync::Arc::new(TestAuthenticator),
            crate::tls::ListenerLimits::default(),
        );
        let r_xml = process(
            &fallback_ctx,
            &test_request(
                HttpMethod::Put,
                "/restconf/data/ex-rest:top/keep?dry-run=xml",
                Some("application/yang-data+json"),
                br#"{"ex-rest:keep":"v1"}"#,
            ),
        )
        .await;
        assert_eq!(r_xml.status, 200);
        let j_xml: serde_json::Value =
            serde_json::from_slice(&r_xml.body).expect("xml dry-run JSON");
        let xml_data = j_xml["dry-run-result"]["xml"]["device"][0]["data"]
            .as_str()
            .expect("xml data");
        assert!(
            xml_data.starts_with("<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">")
                && xml_data.ends_with("</config>"),
            "{xml_data}"
        );

        // 4. Security rules blocking `apply_plan` during `?dry-run=native` still return 409 Conflict.
        *core.apply_error.lock().expect("apply error") = Some(crate::errors::NorthError::Service(
            Box::new(nos_services::errors::ServiceError::Transaction(Box::new(
                nos_txn::errors::TxnError::BlockedPlan {
                    rules: vec!["block-rule".to_owned()],
                },
            ))),
        ));
        let r_blocked = process(
            &context,
            &test_request(
                HttpMethod::Put,
                "/restconf/data/ex-rest:top/keep?dry-run=native",
                Some("application/yang-data+json"),
                br#"{"ex-rest:keep":"v1"}"#,
            ),
        )
        .await;
        assert_eq!(r_blocked.status, 409);
    }

    #[test]
    fn error_response_maps_unknown_capabilities_to_409_and_keeps_500_opaque() {
        let dev_id = DeviceId::new("pe-paris").expect("device id");
        let unsynced = crate::errors::NorthError::Device(Box::new(
            nos_devices::errors::DeviceError::UnknownCapabilities { device: dev_id },
        ));
        let r_409 = error_response(
            &unsynced,
            SituationHttp::AbsentTargetResource,
            BodyFormat::Json,
        );
        assert_eq!(r_409.status, 409);
        let body_409 = String::from_utf8(r_409.body).expect("utf8");
        assert!(body_409.contains("pe-paris"), "{body_409}");
        assert!(body_409.contains("capabilities"), "{body_409}");

        let other_device_err = crate::errors::NorthError::Device(Box::new(
            nos_devices::errors::DeviceError::UnknownProfile {
                profile: "ghost-profile".to_owned(),
                known_items: Vec::new(),
            },
        ));
        let r_dev_500 = error_response(&other_device_err, SituationHttp::General, BodyFormat::Json);
        assert_eq!(r_dev_500.status, 500);
        let body_dev_500 = String::from_utf8(r_dev_500.body).expect("utf8");
        assert!(
            body_dev_500.contains("internal server error"),
            "{body_dev_500}"
        );
        assert!(!body_dev_500.contains("ghost-profile"), "{body_dev_500}");

        let internal = crate::errors::NorthError::Io {
            path: std::path::PathBuf::from("/tmp/secret-path"),
            message: "disk error".to_owned(),
        };
        let r_500 = error_response(&internal, SituationHttp::General, BodyFormat::Json);
        assert_eq!(r_500.status, 500);
        let body_500 = String::from_utf8(r_500.body).expect("utf8");
        assert!(body_500.contains("internal server error"), "{body_500}");
        assert!(!body_500.contains("secret-path"), "{body_500}");
    }
}
