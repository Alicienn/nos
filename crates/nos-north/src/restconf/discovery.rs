//! RESTCONF discovery resources and the server's YANG library.

use std::time::Duration;

use nos_data::path::DataPath;
use nos_yang::context::YangContext;
use serde_json::{Value, json};

use super::data::{BodyFormat, RestconfRequest, RestconfResponse, error_response};
use super::request::HttpMethod;
use crate::errors::{ErrorLabel, ErrorType, NorthError, SituationHttp};
use crate::tls::{AccessAction, ListenersContext, NorthboundTarget};

/// YANG library version exposed by RESTCONF.
pub const VERSION_YANG_LIBRARY: &str = "2019-01-04";
/// RESTCONF root announced by host-meta.
pub const RESTCONF_ROOT: &str = "/restconf";

/// Handles the host-meta, RESTCONF API, monitoring, YANG library and schema resources.
pub async fn process(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    let path = request.uri.split('?').next().unwrap_or_default();
    if path == "/.well-known/host-meta" {
        return if matches!(request.method, HttpMethod::Get | HttpMethod::Head) {
            text_response(
                200,
                "application/xrd+xml",
                host_meta(),
                request.method == HttpMethod::Head,
            )
        } else if request.method == HttpMethod::Options {
            RestconfResponse {
                status: 204,
                in_headers: vec![("Allow".into(), "GET, HEAD, OPTIONS".into())],
                body: Vec::new(),
            }
        } else {
            forbidden_method(request)
        };
    }
    if !matches!(
        request.method,
        HttpMethod::Get | HttpMethod::Head | HttpMethod::Options
    ) {
        return forbidden_method(request);
    }
    if request.method == HttpMethod::Options {
        if path == "/restconf"
            || path == "/restconf/"
            || path == "/restconf/yang-library-version"
            || path == "/restconf/data"
            || path == "/restconf/data/"
            || path.starts_with("/restconf/yang/")
            || path.starts_with("/restconf/data/ietf-yang-library:")
            || path == "/restconf/data/ietf-restconf-monitoring:restconf-state"
            || path == "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities"
            || path == "/restconf/data/ietf-restconf-monitoring:restconf-state/streams"
        {
            return RestconfResponse {
                status: 204,
                in_headers: vec![("Allow".into(), "GET, HEAD, OPTIONS".into())],
                body: Vec::new(),
            };
        }
        return error_for(
            request,
            ErrorLabel::InvalidValue,
            "unknown discovery resource",
        );
    }
    let query = request
        .uri
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or_default();
    if !query.is_empty() && !parameters_discovery_valid(query) {
        return error_for(
            request,
            ErrorLabel::InvalidValue,
            "invalid discovery parameter",
        );
    }
    let head = request.method == HttpMethod::Head;
    let protected = path == "/restconf/data/ietf-yang-library:yang-library"
        || path == "/restconf/data/ietf-yang-library:modules-state"
        || path == "/restconf/data/ietf-restconf-monitoring:restconf-state/streams"
        || path == "/restconf/data"
        || path == "/restconf/data/"
        || path.starts_with("/restconf/yang/");
    if protected {
        let target = if path == "/restconf/data/ietf-restconf-monitoring:restconf-state/streams" {
            DataPath::parse("/ietf-restconf-monitoring:restconf-state/streams")
                .map(NorthboundTarget::Server)
                .unwrap_or_else(|_| NorthboundTarget::Server(DataPath::root()))
        } else {
            NorthboundTarget::Server(DataPath::root())
        };
        if let Err(e) = context
            .core
            .authorize(&request.identity, AccessAction::Read, &target)
        {
            return error_response(&e, SituationHttp::General, format_output(request));
        }
    }
    let schema = context.core.schema_server();
    match path {
        "/restconf" | "/restconf/" => {
            let body = json!({"ietf-restconf:restconf": {"data": {}, "operations": {}, "yang-library-version": VERSION_YANG_LIBRARY}});
            value_response(body, format_output(request), head)
        }
        "/restconf/yang-library-version" => value_response(
            json!({"ietf-restconf:yang-library-version": VERSION_YANG_LIBRARY}),
            format_output(request),
            head,
        ),
        "/restconf/data/ietf-yang-library:yang-library" => {
            let yl = yang_library(&schema);
            value_response(
                json!({"ietf-yang-library:yang-library": yl}),
                format_output(request),
                head,
            )
        }
        "/restconf/data" | "/restconf/data/" => value_response(
            json!({
                "ietf-yang-library:yang-library": yang_library(&schema),
                "ietf-yang-library:modules-state": modules_state(&schema, &|name| context.core.schema_text_served(name))
            }),
            format_output(request),
            head,
        ),
        "/restconf/data/ietf-yang-library:modules-state" => value_response(
            json!({"ietf-yang-library:modules-state": modules_state(&schema, &|name| context.core.schema_text_served(name))}),
            format_output(request),
            head,
        ),
        "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities" => {
            let caps: Vec<Value> = capabilities_restconf()
                .into_iter()
                .map(Value::String)
                .collect();
            value_response(
                json!({"ietf-restconf-monitoring:capabilities": {"capability": caps}}),
                format_output(request),
                head,
            )
        }
        "/restconf/data/ietf-restconf-monitoring:restconf-state/streams" => value_response(
            json!({"ietf-restconf-monitoring:streams": streams_restconf()}),
            format_output(request),
            head,
        ),
        "/restconf/data/ietf-restconf-monitoring:restconf-state" => {
            let caps: Vec<Value> = capabilities_restconf()
                .into_iter()
                .map(Value::String)
                .collect();
            let streams_target =
                DataPath::parse("/ietf-restconf-monitoring:restconf-state/streams")
                    .map(NorthboundTarget::Server)
                    .unwrap_or_else(|_| NorthboundTarget::Server(DataPath::root()));
            let mut state = json!({"capabilities": {"capability": caps}});
            if context
                .core
                .authorize(&request.identity, AccessAction::Read, &streams_target)
                .is_ok()
            {
                state["streams"] = streams_restconf();
            }
            value_response(
                json!({"ietf-restconf-monitoring:restconf-state": state}),
                format_output(request),
                head,
            )
        }
        _ if path.starts_with("/restconf/yang/") => {
            serve_schema(context, request, path, head).await
        }
        _ => error_for(
            request,
            ErrorLabel::InvalidValue,
            "unknown discovery resource",
        ),
    }
}

fn parameters_discovery_valid(query: &str) -> bool {
    if query.len() > 8192 {
        return false;
    }
    let mut depth = false;
    let mut fields = false;
    for part in query.split('&') {
        let Some((name, value)) = part.split_once('=') else {
            return false;
        };
        match name {
            "depth" if !depth => {
                depth = true;
                if value != "unbounded" {
                    match value.parse::<u16>() {
                        Ok(n) if n > 0 => {}
                        _ => return false,
                    }
                }
            }
            "fields" if !fields => {
                fields = true;
                if value.is_empty()
                    || value.len() > 4096
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_:/.(),;%".contains(&b))
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// Builds the XRD document with its single RESTCONF link.
pub fn host_meta() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><XRD xmlns=\"http://docs.oasis-open.org/ns/xri/xrd-1.0\"><Link rel=\"restconf\" href=\"{RESTCONF_ROOT}\" type=\"application/yang-data+json\"/></XRD>"
    )
}

/// Announced RESTCONF capabilities. The parameters `depth` and `fields` are supported by WP413.
pub fn capabilities_restconf() -> Vec<String> {
    [
        "urn:ietf:params:restconf:capability:depth:1.0",
        "urn:ietf:params:restconf:capability:fields:1.0",
        "urn:ietf:params:restconf:capability:with-defaults:1.0",
        "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn streams_restconf() -> Value {
    let entries: Vec<Value> = [
        ("NETCONF", "Default NETCONF event stream"),
        ("alarms", "Device and service alarm notifications"),
        ("audit", "Server audit notifications"),
    ]
    .into_iter()
    .map(|(name, description)| {
        let location = format!("/restconf/streams/{name}");
        json!({
            "name": name,
            "description": description,
            "replay-support": false,
            "access": [
                {"encoding": "xml", "location": location},
                {"encoding": "json", "location": location},
            ]
        })
    })
    .collect();
    json!({"stream": entries})
}

async fn serve_schema(
    context: &ListenersContext,
    request: &RestconfRequest,
    path: &str,
    head: bool,
) -> RestconfResponse {
    let ident = path.trim_start_matches("/restconf/yang/");
    let decoded = decode_segment(ident);
    let Some((name, revision)) = decoded else {
        return error_for(
            request,
            ErrorLabel::InvalidValue,
            "invalid schema identifier",
        );
    };
    let schema = context.core.schema_server();
    let Some(module) = schema.module_ref(&name).filter(|m| {
        revision
            .as_deref()
            .is_none_or(|r| m.revision.as_deref() == Some(r))
    }) else {
        let mut rep = error_for(request, ErrorLabel::InvalidValue, "schema module missing");
        rep.status = 404;
        return rep;
    };
    if !context.core.schema_text_served(&module.name) {
        return error_for(
            request,
            ErrorLabel::AccessDenied,
            "YANG text not distributed",
        );
    }
    match tokio::time::timeout(
        Duration::from_secs(5),
        context
            .core
            .source_module(&name, module.revision.as_deref()),
    )
    .await
    {
        Ok(Ok(source)) => text_response(200, "application/yang", source, head),
        Ok(Err(_)) | Err(_) => {
            error_for(request, ErrorLabel::InvalidValue, "YANG source unavailable")
        }
    }
}

fn decode_segment(ident: &str) -> Option<(String, Option<String>)> {
    if ident.len() > 512 || ident.contains('/') {
        return None;
    }
    let ident = ident.strip_suffix(".yang").unwrap_or(ident);
    let (name, rev) = ident
        .split_once('@')
        .map_or((ident, None), |(n, r)| (n, Some(r)));
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    if let Some(r) = rev
        && (r.len() != 10
            || !r.bytes().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            }))
    {
        return None;
    }
    Some((name.to_owned(), rev.map(str::to_owned)))
}

fn modules_state(schema: &YangContext, served: &dyn Fn(&str) -> bool) -> Value {
    let modules: Vec<Value> = schema
        .modules_ref()
        .iter()
        .map(|m| {
            let sub: Vec<Value> = m.sub_modules.iter().map(|(n, r)| { let mut v = json!({"name":n}); if let Some(r) = r { v["revision"] = json!(r); } v }).collect();
            let deviations: Vec<Value> = m.deviations.iter().filter(|name| *name != &m.name)
                .filter_map(|name| schema.module_ref(name).map(|d| { let mut v = json!({"name":d.name}); if let Some(r) = &d.revision { v["revision"] = json!(r); } v })).collect();
            let mut value = json!({"name":m.name,"namespace":m.namespace,"conformance-type":if m.implemented {"implement"} else {"import"},"submodule":sub,"deviation":deviations,"feature":m.active_features});
            if let Some(revision) = &m.revision { value["revision"] = json!(revision); }
            if served(&m.name) {
                value["schema"] = json!(format!("/restconf/yang/{}{}",m.name,m.revision.as_ref().map(|r|format!("@{r}")).unwrap_or_default()));
            }
            value
        })
        .collect();
    json!({"module-set-id": schema.fingerprint().to_string(), "module": modules})
}

fn yang_library(schema: &YangContext) -> Value {
    let modules: Vec<Value> = schema
        .library()
        .entries()
        .iter()
        .map(|m| {
            let mut value = json!({"name":m.name,"namespace":m.namespace,"feature":m.features});
            if let Some(revision) = &m.revision {
                value["revision"] = json!(revision);
            }
            let dev: Vec<&str> = m
                .deviations
                .iter()
                .filter(|d| *d != &m.name)
                .map(String::as_str)
                .collect();
            if !dev.is_empty() {
                value["deviation"] = json!(dev);
            }
            value
        })
        .collect();
    let id = schema.fingerprint().to_string();
    json!({"content-id":id,"module-set":[{"name":"nos-server","module":modules}],"schema":[{"name":"nos-server-schema","module-set":["nos-server"]}],"datastore":[{"name":"ietf-datastores:running","schema":"nos-server-schema"},{"name":"ietf-datastores:candidate","schema":"nos-server-schema"}]})
}

fn format_output(req: &RestconfRequest) -> BodyFormat {
    if req.in_header("Accept").is_some_and(accept_xml) {
        BodyFormat::Xml
    } else {
        BodyFormat::Json
    }
}

fn accept_xml(value: &str) -> bool {
    value.split(',').any(|entry| {
        let mut parts = entry.split(';');
        let is_xml = parts.next().is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/yang-data+xml")
        });
        is_xml
            && parts.all(|parameter| {
                let Some((name, value)) = parameter.trim().split_once('=') else {
                    return true;
                };
                !name.trim().eq_ignore_ascii_case("q")
                    || value
                        .trim()
                        .parse::<f32>()
                        .is_ok_and(|q| q > 0.0 && q <= 1.0)
            })
    })
}

fn value_response(value: Value, format: BodyFormat, head: bool) -> RestconfResponse {
    if format == BodyFormat::Json {
        let body = serde_json::to_vec(&value).unwrap_or_default();
        return RestconfResponse {
            status: 200,
            in_headers: vec![
                ("Content-Type".into(), format.type_media().into()),
                ("Cache-Control".into(), "no-cache".into()),
            ],
            body: if head { Vec::new() } else { body },
        };
    }
    let xml = value_xml(&value);
    RestconfResponse {
        status: 200,
        in_headers: vec![
            ("Content-Type".into(), format.type_media().into()),
            ("Cache-Control".into(), "no-cache".into()),
        ],
        body: if head { Vec::new() } else { xml.into_bytes() },
    }
}

fn value_xml(value: &Value) -> String {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(key, v)| {
                let (module, local) = key.split_once(':').unwrap_or(("", key));
                let ns = match module {
                    "ietf-restconf" => "urn:ietf:params:xml:ns:yang:ietf-restconf",
                    "ietf-yang-library" => "urn:ietf:params:xml:ns:yang:ietf-yang-library",
                    "ietf-restconf-monitoring" => {
                        "urn:ietf:params:xml:ns:yang:ietf-restconf-monitoring"
                    }
                    _ => "",
                };
                let attr = if ns.is_empty() {
                    String::new()
                } else {
                    format!(" xmlns=\"{}\"", escape_xml(ns))
                };
                xml_members(local, &attr, v)
            })
            .collect(),
        Value::Array(a) => a.iter().map(value_xml).collect(),
        Value::String(s) => escape_xml(s),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn xml_members(local: &str, attr: &str, value: &Value) -> String {
    match value {
        Value::Array(items) => items
            .iter()
            .map(|item| format!("<{local}{attr}>{}</{local}>", value_xml(item)))
            .collect(),
        _ => format!("<{local}{attr}>{}</{local}>", value_xml(value)),
    }
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn text_response(status: u16, media: &str, text: String, head: bool) -> RestconfResponse {
    RestconfResponse {
        status,
        in_headers: vec![("Content-Type".into(), media.into())],
        body: if head { Vec::new() } else { text.into_bytes() },
    }
}
fn error_for(req: &RestconfRequest, tag: ErrorLabel, message: &str) -> RestconfResponse {
    error_response(
        &NorthError::Protocol {
            error_type: ErrorType::Application,
            label: tag,
            path: None,
            message: message.into(),
            app_tag: None,
            info: Vec::new(),
        },
        SituationHttp::General,
        format_output(req),
    )
}
fn forbidden_method(req: &RestconfRequest) -> RestconfResponse {
    let mut r = error_for(
        req,
        ErrorLabel::OperationNotSupported,
        "HTTP method not allowed for discovery",
    );
    r.status = 405;
    r.in_headers
        .push(("Allow".into(), "GET, HEAD, OPTIONS".into()));
    r
}

#[cfg(test)]
mod tests {
    use super::{
        capabilities_restconf, host_meta, modules_state, process, value_xml, yang_library,
    };
    use crate::errors::{ErrorLabel, ErrorType, NorthError};
    use crate::restconf::data::{RestconfRequest, RestconfResponse};
    use crate::restconf::request::HttpMethod;
    use crate::tls::{
        AccessAction, Authenticator, Core, Datastore, FutureCore, Identity, Listener,
        ListenerLimits, ListenersContext, Method, NorthCommitOptions, NorthConfirmationState,
        NorthPlan, NorthboundCommitResult, NorthboundLock, NorthboundModification,
        NorthboundTarget, ReadVersion,
    };
    use nos_data::codec_json::OperationTree;
    use nos_data::tree::DataTree;
    use nos_store::engine::DeviceId;
    use nos_store::history_log::CommitSummary;
    use nos_yang::context::ContextBuilder;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct ReadRefusalCore {
        schema: Arc<nos_yang::context::YangContext>,
        calls_authorize: AtomicUsize,
    }

    fn failure<T: Send + 'static>() -> FutureCore<'static, T> {
        Box::pin(std::future::ready(Err(NorthError::Usage {
            message: "unexpected call".into(),
        })))
    }

    impl Core for ReadRefusalCore {
        fn schema_server(&self) -> Arc<nos_yang::context::YangContext> {
            Arc::clone(&self.schema)
        }
        fn schema_device(
            &self,
            _: &DeviceId,
        ) -> FutureCore<'_, Arc<nos_yang::context::YangContext>> {
            failure()
        }
        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            failure()
        }
        fn read_config(
            &self,
            _: &Identity,
            _: Datastore,
            _: &NorthboundTarget,
            _: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            failure()
        }
        fn read_state(
            &self,
            _: &Identity,
            _: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            failure()
        }
        fn prepare_plan(
            &self,
            _: &Identity,
            _: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            failure()
        }
        fn prepare_candidate_plan(&self, _: &Identity) -> FutureCore<'_, NorthPlan> {
            failure()
        }
        fn apply_plan(
            &self,
            _: &Identity,
            _: &NorthPlan,
            _: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            failure()
        }
        fn modify_candidate(
            &self,
            _: &Identity,
            _: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            failure()
        }
        fn validate(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
            failure()
        }
        fn cancel_candidate(&self, _: &Identity) -> FutureCore<'_, ()> {
            failure()
        }
        fn set_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
            failure()
        }
        fn release_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
            failure()
        }
        fn session_terminated(&self, _: u32) -> FutureCore<'_, ()> {
            failure()
        }
        fn holding_lock(&self, _: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            failure()
        }
        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            failure()
        }
        fn confirm(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
            failure()
        }
        fn cancel_confirmation(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
            failure()
        }
        fn execute_operation(
            &self,
            _: &Identity,
            _: Option<&DeviceId>,
            _: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            failure()
        }
        fn source_module(&self, _: &str, _: Option<&str>) -> FutureCore<'_, String> {
            failure()
        }
        fn history_log(&self, _: &Identity, _: usize) -> FutureCore<'_, Vec<CommitSummary>> {
            failure()
        }
        fn authorize(
            &self,
            _: &Identity,
            action: AccessAction,
            _: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            assert_eq!(action, AccessAction::Read);
            self.calls_authorize.fetch_add(1, Ordering::SeqCst);
            Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::AccessDenied,
                path: None,
                message: "read refused".into(),
                app_tag: None,
                info: Vec::new(),
            })
        }
    }

    struct AuthTest;
    impl Authenticator for AuthTest {
        fn verify_password(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Usage {
                message: "not used".into(),
            })
        }
        fn verify_public_key(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Usage {
                message: "not used".into(),
            })
        }
        fn identity_from_certificate(
            &self,
            _: &[u8],
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Usage {
                message: "not used".into(),
            })
        }
    }

    fn request(uri: &str) -> RestconfRequest {
        RestconfRequest {
            method: HttpMethod::Get,
            uri: uri.into(),
            in_headers: vec![("Accept".into(), "application/yang-data+json".into())],
            body: Vec::new(),
            identity: Identity::new_value(
                "test",
                Method::Password,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Listener::Restconf,
            ),
        }
    }

    #[tokio::test]
    async fn dummy_core_refuses_calls_outside_read_discovery() {
        let schema = Arc::new(ContextBuilder::new().compile().expect("valid schema"));
        let core = ReadRefusalCore {
            schema,
            calls_authorize: AtomicUsize::new(0),
        };
        let identity = Identity::new_value(
            "test",
            Method::Password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Listener::Restconf,
        );
        let target = NorthboundTarget::Server(nos_data::path::DataPath::root());
        let device = DeviceId::new("sim1").expect("valid identifier");
        assert!(core.schema_device(&device).await.is_err());
        assert!(core.list_devices().await.is_err());
        assert!(
            core.read_config(&identity, Datastore::Running, &target, ReadVersion::Current)
                .await
                .is_err()
        );
        assert!(core.read_state(&identity, &target).await.is_err());
        assert!(core.prepare_plan(&identity, Vec::new()).await.is_err());
        assert!(core.prepare_candidate_plan(&identity).await.is_err());
        assert!(core.modify_candidate(&identity, Vec::new()).await.is_err());
        assert!(core.validate(&identity, Datastore::Running).await.is_err());
        assert!(core.cancel_candidate(&identity).await.is_err());
        assert!(core.set_lock(&identity, Datastore::Running).await.is_err());
        assert!(
            core.release_lock(&identity, Datastore::Running)
                .await
                .is_err()
        );
        assert!(core.session_terminated(1).await.is_err());
        assert!(core.holding_lock(Datastore::Running).await.is_err());
        assert!(core.confirmation_state().await.is_err());
        assert!(core.confirm(&identity, None).await.is_err());
        assert!(core.cancel_confirmation(&identity, None).await.is_err());
        assert!(core.source_module("ietf-test", None).await.is_err());
        assert!(core.history_log(&identity, 1).await.is_err());
        let auth = AuthTest;
        assert!(
            auth.verify_password("test", "placeholder", identity.address, Listener::Restconf)
                .is_err()
        );
        assert!(
            auth.verify_public_key(
                "test",
                "ssh-ed25519 AAAA",
                identity.address,
                Listener::Restconf
            )
            .is_err()
        );
        assert!(
            auth.identity_from_certificate(&[], identity.address, Listener::Restconf)
                .is_err()
        );
        assert_eq!(core.calls_authorize.load(Ordering::SeqCst), 0);
    }

    fn context(core: Arc<ReadRefusalCore>) -> ListenersContext {
        ListenersContext::new(core, Arc::new(AuthTest), ListenerLimits::default())
    }

    // exigence: RFC8040-1.3-MUST-1
    #[tokio::test]
    async fn reading_root_data_is_authorized_before_serving_library() {
        let schema = ContextBuilder::new().compile().expect("valid schema");
        let core = Arc::new(ReadRefusalCore {
            schema: Arc::new(schema),
            calls_authorize: AtomicUsize::new(0),
        });
        let ctx = context(Arc::clone(&core));
        for path in ["/restconf/data", "/restconf/data/"] {
            let response: RestconfResponse = process(&ctx, &request(path)).await;
            assert_eq!(response.status, 403);
        }
        assert_eq!(core.calls_authorize.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn discovery_error_reads_accept_with_case_and_q() {
        let schema = Arc::new(ContextBuilder::new().compile().expect("valid schema"));
        let core = Arc::new(ReadRefusalCore {
            schema,
            calls_authorize: AtomicUsize::new(0),
        });
        let ctx = context(core);
        let mut req = request("/restconf/data");
        req.in_headers[0].1 = "APPLICATION/YANG-DATA+XML; q=0.8".into();
        let xml = process(&ctx, &req).await;
        assert!(xml.in_headers.iter().any(|(name, value)| name == "Content-Type" && value == "application/yang-data+xml"));
        req.in_headers[0].1 = "application/yang-data+xml; q=0, application/yang-data+json".into();
        let json = process(&ctx, &req).await;
        assert!(
            json.in_headers.iter().any(
                |(name, value)| name == "Content-Type" && value == "application/yang-data+json"
            )
        );
    }

    #[test]
    fn host_meta_contains_link_and_announces_supported_capabilities() {
        let h = host_meta();
        assert_eq!(h.matches("rel=\"restconf\"").count(), 1);
        let caps = capabilities_restconf();
        assert!(caps.iter().any(|c| c.contains("defaults")));
        assert!(caps.iter().any(|c| c.ends_with(":depth:1.0")));
        assert!(caps.iter().any(|c| c.ends_with(":fields:1.0")));
    }

    #[test]
    fn content_id_is_stable_for_schema() {
        let schema = ContextBuilder::new().compile().expect("valid empty schema");
        let a = yang_library(&schema);
        let b = yang_library(&schema);
        assert_eq!(a["content-id"], b["content-id"]);
    }

    // exigence: RFC8525-4-MUST-2
    #[test]
    fn revisions_absent_omitted_and_xml_repeated_entries() {
        let schema = ContextBuilder::new().compile().expect("valid empty schema");
        let state = modules_state(&schema, &|_| true);
        assert!(
            state["module"]
                .as_array()
                .is_some_and(|items| items.iter().all(|m| !m
                    .as_object()
                    .is_some_and(|o| o.get("revision").is_some_and(serde_json::Value::is_null))))
        );
        let xml = value_xml(
            &serde_json::json!({"ietf-restconf-monitoring:capabilities":{"capability":["a", "b"]}}),
        );
        assert_eq!(xml.matches("<capability>").count(), 2);
    }

    #[test]
    fn modules_state_announces_features_and_module_url_example() {
        let schema = ContextBuilder::new()
            .add_module_text(
                "module ex { namespace \"urn:ex\"; prefix ex; feature option; }",
                nos_yang::context::FormatSource::Yang,
            )
            .expect("valid YANG module")
            .activate_features("ex", &["option"])
            .compile()
            .expect("declared feature");
        let state = modules_state(&schema, &|_| true);
        let module = &state["module"][0];
        assert_eq!(module["feature"], serde_json::json!(["option"]));
        assert_eq!(module["schema"], "/restconf/yang/ex");
    }
}
