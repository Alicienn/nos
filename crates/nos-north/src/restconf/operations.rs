//! RESTCONF RPCs and actions. Executed operations go through the `Core` facade.

use std::sync::Arc;

use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, OperationDirection,
    OperationTree, decoder_operation_json, encoder_operation_json,
};
use nos_data::path::{DataPath, Predicate};
use nos_yang::schema::NodeKind;

use super::data::{BodyFormat, RestconfRequest, RestconfResponse, error_response};
use super::request::HttpMethod;
use crate::errors::{ErrorLabel, ErrorType, NorthError, SituationHttp};
use crate::tls::{ListenersContext, NorthboundTarget};

/// Handles a request on `/restconf/operations[/...]`: `GET` of the list, `POST` of an RPC.
/// Schema and core errors are returned in RESTCONF format.
pub async fn process(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    let path = request.uri.split('?').next().unwrap_or_default();
    if path == "/restconf/operations" || path == "/restconf/operations/" {
        return process_list(context, request).await;
    }
    if request.method == HttpMethod::Options && path.starts_with("/restconf/operations/") {
        return RestconfResponse {
            status: 204,
            in_headers: vec![("Allow".into(), "POST, OPTIONS".into())],
            body: Vec::new(),
        };
    }
    if request.method != HttpMethod::Post {
        return forbidden_method(request);
    }
    let Some(operation) = path.strip_prefix("/restconf/operations/") else {
        return error_with_format(
            ErrorLabel::InvalidValue,
            "invalid RESTCONF operation URI",
            format_output(request),
        );
    };
    let Ok(operation) = DataPath::parse(&format!("/{operation}")) else {
        return error_with_format(
            ErrorLabel::InvalidValue,
            "invalid RPC path",
            format_output(request),
        );
    };
    let schema = context.core.schema_server();
    execute(
        context,
        request,
        NorthboundTarget::Server(operation),
        schema,
    )
    .await
}

/// Executes an action carried by a data node, with its list keys.
pub async fn execute_action(
    context: &ListenersContext,
    request: &RestconfRequest,
    target: &NorthboundTarget,
) -> RestconfResponse {
    if request.method != HttpMethod::Post {
        return forbidden_method(request);
    }
    let operation_target = server_action_target(target).unwrap_or_else(|| target.clone());
    if let Err(e) = context.core.authorize(
        &request.identity,
        crate::tls::AccessAction::Execution,
        &operation_target,
    ) {
        return error_response(&e, SituationHttp::General, format_output(request));
    }
    let schema = match &operation_target {
        NorthboundTarget::Server(_) => context.core.schema_server(),
        NorthboundTarget::Device { id, .. } => match context.core.schema_device(id).await {
            Ok(schema) => schema,
            Err(e) => {
                return error_response(
                    &e,
                    SituationHttp::AbsentTargetResource,
                    format_output(request),
                );
            }
        },
    };
    execute_authorized(context, request, operation_target, schema).await
}

fn server_action_target(target: &NorthboundTarget) -> Option<NorthboundTarget> {
    let NorthboundTarget::Server(path) = target else {
        return Some(target.clone());
    };
    let step = path
        .steps()
        .iter()
        .find(|e| matches!(e.module.as_deref(), Some("ncs" | "tailf-ncs")) && e.name == "device")?;
    let Predicate::Keys(keys) = &step.predicate else {
        return None;
    };
    if !keys.iter().any(|(key, _)| key == "name") {
        return None;
    }
    Some(NorthboundTarget::Server(path.clone()))
}

async fn process_list(context: &ListenersContext, request: &RestconfRequest) -> RestconfResponse {
    if !matches!(
        request.method,
        HttpMethod::Get | HttpMethod::Head | HttpMethod::Post | HttpMethod::Options
    ) {
        return forbidden_method(request);
    }
    if request.method == HttpMethod::Options {
        return RestconfResponse {
            status: 204,
            in_headers: vec![("Allow".into(), "GET, HEAD, OPTIONS".into())],
            body: Vec::new(),
        };
    }
    if request.method == HttpMethod::Post {
        let mut rep = error_with_format(
            ErrorLabel::OperationNotSupported,
            "HTTP method not allowed for the list of operations",
            format_output(request),
        );
        rep.status = 405;
        rep.in_headers
            .push(("Allow".into(), "GET, HEAD, OPTIONS".into()));
        return rep;
    }
    if let Err(e) = context.core.authorize(
        &request.identity,
        crate::tls::AccessAction::Read,
        &NorthboundTarget::Server(DataPath::root()),
    ) {
        return error_response(&e, SituationHttp::General, format_output(request));
    }
    let mut operations = serde_json::Map::new();
    let schema = context.core.schema_server();
    for rpc in schema.rpcs() {
        operations.insert(
            format!("{}:{}", rpc.module(), rpc.name()),
            serde_json::json!({}),
        );
    }
    let body = serde_json::json!({"ietf-restconf:operations": operations});
    json_response(200, body, request.method == HttpMethod::Head)
}

async fn execute(
    context: &ListenersContext,
    request: &RestconfRequest,
    target: NorthboundTarget,
    schema: Arc<nos_yang::context::YangContext>,
) -> RestconfResponse {
    if let Err(e) = context.core.authorize(
        &request.identity,
        crate::tls::AccessAction::Execution,
        &target,
    ) {
        return error_response(&e, SituationHttp::General, format_output(request));
    }
    execute_authorized(context, request, target, schema).await
}

async fn execute_authorized(
    context: &ListenersContext,
    request: &RestconfRequest,
    target: NorthboundTarget,
    schema: Arc<nos_yang::context::YangContext>,
) -> RestconfResponse {
    if request.body.len() > context.limits.message_max_size {
        return error_with_format(
            ErrorLabel::TooBig,
            "operation body too large",
            format_output(request),
        );
    }
    let request_text = request
        .uri
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or_default();
    if !request_text.is_empty() {
        return error_with_format(
            ErrorLabel::InvalidValue,
            "query parameter not supported for an operation",
            format_output(request),
        );
    }
    let path = target.path().clone();
    let Some(module) = path.steps().last().and_then(|e| e.module.as_deref()) else {
        return error_with_format(
            ErrorLabel::InvalidValue,
            "operation module missing",
            format_output(request),
        );
    };
    let schema_node = match schema.node(&schema_path(&path)) {
        Ok(n) if matches!(n.kind(), NodeKind::Rpc | NodeKind::Action) => n,
        _ => {
            let mut rep = error_with_format(
                ErrorLabel::InvalidValue,
                "unknown YANG operation",
                format_output(request),
            );
            rep.status = 404;
            return rep;
        }
    };
    let schema_entry = schema_node
        .children()
        .iter()
        .any(|n| n.kind() == NodeKind::Entry);
    if !schema_entry && !request.body.is_empty() {
        return error_with_format(
            ErrorLabel::UnknownElement,
            "this operation does not accept input",
            format_output(request),
        );
    }
    if request.body.is_empty() && schema_entry {
        return error_with_format(
            ErrorLabel::MissingElement,
            "required input body missing",
            format_output(request),
        );
    }
    let json = if request.body.is_empty() {
        format!(r#"{{"{module}:input":{{}}}}"#)
    } else {
        if !request
            .in_header("Content-Type")
            .is_some_and(content_type_json)
        {
            let mut rep = error_with_format(
                ErrorLabel::MalformedMessage,
                "JSON Content-Type for operation required",
                format_output(request),
            );
            rep.status = 415;
            return rep;
        }
        match std::str::from_utf8(&request.body) {
            Ok(s) => s.to_owned(),
            Err(_) => {
                return error_with_format(
                    ErrorLabel::MalformedMessage,
                    "JSON body not UTF-8",
                    format_output(request),
                );
            }
        }
    };
    let entry = if schema_entry {
        match decoder_operation_json(
            &schema,
            json.as_bytes(),
            &JsonDecodingContext::OperationEntry(path.clone()),
            &JsonDecodingOptions::default(),
        ) {
            Ok(a) => {
                let schema_entry = schema_node
                    .children()
                    .into_iter()
                    .find(|n| n.kind() == NodeKind::Entry);
                if schema_entry.is_some_and(|input| !mandatory_satisfied(input, &a.nodes)) {
                    return error_with_format(
                        ErrorLabel::MissingElement,
                        "required element missing from input",
                        format_output(request),
                    );
                }
                a
            }
            Err(e) => return operation_data_error(e, format_output(request)),
        }
    } else {
        if !request.body.is_empty() {
            return error_with_format(
                ErrorLabel::UnknownElement,
                "input not allowed for this operation",
                format_output(request),
            );
        }
        OperationTree {
            schema: Arc::clone(&schema),
            operation: path.clone(),
            direction: OperationDirection::Entry,
            nodes: Vec::new(),
        }
    };
    let identity = &request.identity;
    let device = target.device();
    let outcome = context
        .core
        .execute_operation(identity, device, entry)
        .await;
    let output = match outcome {
        Ok(s) => s,
        Err(e) => {
            let mut rep = error_response(&e, SituationHttp::General, format_output(request));
            if schema_node.kind() == NodeKind::Action && rep.status == 400 {
                rep.status = 404;
            }
            return super::data::finalize_cluster_redirect(rep, request);
        }
    };
    let Some(output) = output else {
        return RestconfResponse::empty(204);
    };
    let format = format_output(request);
    let rendered = if format == BodyFormat::Json {
        encoder_operation_json(&output, &JsonEncodingOptions::default())
    } else {
        operation_json_to_xml(&output)
    };
    match rendered {
        Ok(text) => RestconfResponse {
            status: 200,
            in_headers: vec![("Content-Type".into(), format.type_media().into())],
            body: text.into_bytes(),
        },
        Err(e) => error_response(
            &NorthError::Data(Box::new(e)),
            SituationHttp::General,
            format,
        ),
    }
}

fn mandatory_satisfied(
    parent: nos_yang::schema::NodeSchema<'_>,
    nodes: &[nos_data::codec_json::NodeOperation],
) -> bool {
    parent
        .children()
        .into_iter()
        .all(|child| match child.kind() {
            NodeKind::Choice => {
                let cases = child.children();
                let selected = cases.iter().any(|case| sub_tree_present(*case, nodes));
                (!child.mandatory() || selected)
                    && (!selected
                        || cases.iter().all(|case| {
                            !sub_tree_present(*case, nodes) || mandatory_satisfied(*case, nodes)
                        }))
            }
            NodeKind::Case => mandatory_satisfied(child, nodes),
            _ => {
                let present = operation_contains(nodes, child.id());
                let descendants_valid = match child.kind() {
                    NodeKind::Container { presence: true } if present => {
                        mandatory_satisfied(child, nodes)
                    }
                    NodeKind::Container { presence: false } => mandatory_satisfied(child, nodes),
                    NodeKind::List if present => mandatory_satisfied(child, nodes),
                    _ => true,
                };
                (!child.mandatory() || present) && descendants_valid
            }
        })
}

fn sub_tree_present(
    schema: nos_yang::schema::NodeSchema<'_>,
    nodes: &[nos_data::codec_json::NodeOperation],
) -> bool {
    operation_contains(nodes, schema.id())
        || schema
            .children()
            .iter()
            .any(|e| sub_tree_present(*e, nodes))
}

fn content_type_json(value: &str) -> bool {
    value.split(';').next().is_some_and(|media| {
        media
            .trim()
            .eq_ignore_ascii_case("application/yang-data+json")
    })
}

fn operation_contains(
    nodes: &[nos_data::codec_json::NodeOperation],
    id: nos_yang::context::SchemaNodeId,
) -> bool {
    nodes.iter().any(|n| match n {
        nos_data::codec_json::NodeOperation::Leaf { node, .. }
        | nos_data::codec_json::NodeOperation::ListLeaf { node, .. } => *node == id,
        nos_data::codec_json::NodeOperation::Container { node, children } => {
            *node == id || operation_contains(children, id)
        }
        nos_data::codec_json::NodeOperation::List { node, children, .. } => {
            *node == id || operation_contains(children, id)
        }
    })
}

fn schema_path(path: &DataPath) -> String {
    let mut outcome = String::new();
    let mut previous_module: Option<&str> = None;
    for step in path.steps() {
        outcome.push('/');
        if let Some(module) = step.module.as_deref()
            && previous_module != Some(module)
        {
            outcome.push_str(module);
            outcome.push(':');
            previous_module = Some(module);
        }
        outcome.push_str(&step.name);
    }
    outcome
}

fn operation_data_error(e: nos_data::errors::DataError, format: BodyFormat) -> RestconfResponse {
    let tag = ErrorLabel::from_text(e.netconf_label()).unwrap_or(ErrorLabel::OperationFailed);
    let message = match tag {
        ErrorLabel::UnknownElement => "unknown input element",
        ErrorLabel::MissingElement => "required element missing",
        ErrorLabel::MalformedMessage => "malformed JSON operation body",
        ErrorLabel::TooBig => "operation body too large",
        _ => "invalid operation input",
    };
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
        format,
    )
}

fn operation_json_to_xml(tree: &OperationTree) -> Result<String, nos_data::errors::DataError> {
    let json = encoder_operation_json(tree, &JsonEncodingOptions::default())?;
    let value: serde_json::Value =
        serde_json::from_str(&json).map_err(|_| nos_data::errors::DataError::JsonMalformed {
            line: 1,
            column: 1,
            reason: "invalid internal JSON output".into(),
        })?;
    let Some((key, content)) = value.as_object().and_then(|o| o.iter().next()) else {
        return Ok(String::new());
    };
    let (module, name) = key.split_once(':').unwrap_or(("", key));
    let ns = tree
        .schema
        .module(module)
        .map(|m| m.namespace)
        .unwrap_or_default();
    let mut xml = format!("<{name} xmlns=\"{}\">", xml_escape(&ns));
    if let Some(obj) = content.as_object() {
        for (k, v) in obj {
            xml.push_str(&xml_members(k, v));
        }
    }
    xml.push_str(&format!("</{name}>"));
    Ok(xml)
}

fn xml_members(key: &str, value: &serde_json::Value) -> String {
    let local = key.split_once(':').map_or(key, |(_, n)| n);
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .map(|v| format!("<{local}>{}</{local}>", xml_value(v)))
            .collect(),
        _ => format!("<{local}>{}</{local}>", xml_value(value)),
    }
}

fn xml_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => xml_escape(s),
        serde_json::Value::Array(a) => a.iter().map(xml_value).collect::<String>(),
        serde_json::Value::Object(o) => o.iter().map(|(k, v)| xml_members(k, v)).collect(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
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

fn error_with_format(tag: ErrorLabel, message: &str, format: BodyFormat) -> RestconfResponse {
    error_response(
        &NorthError::Protocol {
            error_type: ErrorType::Application,
            label: tag,
            path: None,
            message: message.to_owned(),
            app_tag: None,
            info: Vec::new(),
        },
        SituationHttp::General,
        format,
    )
}

fn forbidden_method(request: &RestconfRequest) -> RestconfResponse {
    let mut r = error_with_format(
        ErrorLabel::OperationNotSupported,
        "HTTP method not allowed for an operation",
        format_output(request),
    );
    r.status = 405;
    r.in_headers.push(("Allow".into(), "POST, OPTIONS".into()));
    r
}

fn json_response(status: u16, value: serde_json::Value, head: bool) -> RestconfResponse {
    let body = serde_json::to_vec(&value).unwrap_or_default();
    RestconfResponse {
        status,
        in_headers: vec![("Content-Type".into(), "application/yang-data+json".into())],
        body: if head { Vec::new() } else { body },
    }
}

#[cfg(test)]
mod tests {
    use super::{content_type_json, process, xml_escape, xml_members};
    use crate::errors::NorthError;
    use crate::restconf::data::RestconfRequest;
    use crate::restconf::request::HttpMethod;
    use crate::tls::{
        Authenticator, Core, Datastore, FutureCore, Identity, Listener, ListenerLimits,
        ListenersContext, Method, NorthCommitOptions, NorthConfirmationState, NorthPlan,
        NorthboundCommitResult, NorthboundLock, NorthboundModification, NorthboundTarget,
        ReadVersion,
    };
    use nos_data::codec_json::{
        JsonDecodingContext, JsonDecodingOptions, OperationTree, decoder_operation_json,
    };
    use nos_data::tree::DataTree;
    use nos_store::engine::DeviceId;
    use nos_store::history_log::CommitSummary;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    const YANG_REQUEST: &str = r#"module ex-presence { yang-version 1.1; namespace "urn:ex:presence"; prefix ex; rpc lancer { input { leaf-list charge { type string; } container optionnel { presence "active explicitement"; leaf obligatoire { type string; mandatory true; } } } } rpc vider { output { leaf vide { type empty; } } } }"#;

    struct RequestCore {
        schema: Arc<YangContext>,
        calls_authorize: AtomicUsize,
        calls_operation: AtomicUsize,
    }

    fn failure<T: Send + 'static>() -> FutureCore<'static, T> {
        Box::pin(std::future::ready(Err(NorthError::Usage {
            message: "unexpected call".into(),
        })))
    }

    impl Core for RequestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(&self.schema)
        }
        fn schema_device(&self, _: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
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
            entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            self.calls_operation.fetch_add(1, Ordering::SeqCst);
            let output = if entry.operation.to_string() == "/ex-presence:vider" {
                decoder_operation_json(
                    &self.schema,
                    br#"{"ex-presence:output":{"vide":[null]}}"#,
                    &JsonDecodingContext::OperationOutput(entry.operation.clone()),
                    &JsonDecodingOptions::default(),
                )
                .map(Some)
                .map_err(|e| NorthError::Usage {
                    message: e.to_string(),
                })
            } else {
                Ok(None)
            };
            Box::pin(std::future::ready(output))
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
            _: crate::tls::AccessAction,
            _: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            self.calls_authorize.fetch_add(1, Ordering::SeqCst);
            Ok(())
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

    fn context() -> (ListenersContext, Arc<RequestCore>) {
        let schema = ContextBuilder::new()
            .add_module_text(YANG_REQUEST, FormatSource::Yang)
            .expect("valid YANG module")
            .compile()
            .expect("valid schema");
        let core = Arc::new(RequestCore {
            schema: Arc::new(schema),
            calls_authorize: AtomicUsize::new(0),
            calls_operation: AtomicUsize::new(0),
        });
        let context = ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::new(AuthTest),
            ListenerLimits::default(),
        );
        (context, core)
    }

    fn request(uri: &str, method: HttpMethod, body: &[u8], accept: &str) -> RestconfRequest {
        RestconfRequest {
            method,
            uri: uri.into(),
            in_headers: vec![
                ("Content-Type".into(), "application/yang-data+json".into()),
                ("Accept".into(), accept.into()),
            ],
            body: body.to_vec(),
            identity: Identity::new_value(
                "test",
                Method::Password,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Listener::Restconf,
            ),
        }
    }

    // exigence: RFC8040-3.6.1-MUST-1
    #[tokio::test]
    async fn rpc_request_does_not_check_children_of_absent_presence_container() {
        let (context, core) = context();
        let response = process(
            &context,
            &request(
                "/restconf/operations/ex-presence:lancer",
                HttpMethod::Post,
                br#"{"ex-presence:input":{}}"#,
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(response.status, 204);
        assert_eq!(core.calls_operation.load(Ordering::SeqCst), 1);
    }

    // exigence: RFC8040-3.6.2-MUST-1
    #[tokio::test]
    async fn xml_output_encodes_leaf_empty_as_empty_element() {
        let (context, _) = context();
        let response = process(
            &context,
            &request(
                "/restconf/operations/ex-presence:vider",
                HttpMethod::Post,
                b"",
                "Application/Yang-Data+XML; q=1",
            ),
        )
        .await;
        let xml = String::from_utf8(response.body).expect("XML UTF-8");
        assert_eq!(response.status, 200);
        assert!(xml.contains("<vide></vide>"));
        assert!(!xml.contains("<vide>null</vide>"));
    }

    #[tokio::test]
    async fn options_operation_and_list_denial_post_have_correct_allow() {
        let (context, _) = context();
        let options = process(
            &context,
            &request(
                "/restconf/operations/ex-presence:vider",
                HttpMethod::Options,
                b"",
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(options.status, 204);
        let post = process(
            &context,
            &request(
                "/restconf/operations",
                HttpMethod::Post,
                b"",
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(post.status, 405);
        assert!(
            post.in_headers
                .iter()
                .any(|(name, value)| name == "Allow" && value == "GET, HEAD, OPTIONS")
        );
    }

    // exigence: RFC8040-3.3.2-MUST-1
    #[tokio::test]
    async fn get_list_operations_calls_authorize_on_read() {
        let (context, core) = context();
        let response = process(
            &context,
            &request(
                "/restconf/operations",
                HttpMethod::Get,
                b"",
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(response.status, 200);
        assert_eq!(core.calls_authorize.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn operation_error_follows_accept_and_weighted_q() {
        let (context, _) = context();
        let xml = process(
            &context,
            &request(
                "/restconf/operations/ex-presence:absente",
                HttpMethod::Post,
                b"",
                "APPLICATION/YANG-DATA+XML; q=0.8",
            ),
        )
        .await;
        let json = process(
            &context,
            &request(
                "/restconf/operations/ex-presence:absente",
                HttpMethod::Post,
                b"",
                "application/yang-data+xml; q=0, application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(xml.status, 404);
        assert!(xml.in_headers.iter().any(|(name, value)| name == "Content-Type" && value == "application/yang-data+xml"));
        assert_eq!(json.status, 404);
        assert!(
            json.in_headers.iter().any(
                |(name, value)| name == "Content-Type" && value == "application/yang-data+json"
            )
        );
    }

    #[tokio::test]
    async fn core_dummy_returns_error_on_unused_calls() {
        let (_, core) = context();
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
        assert_eq!(core.calls_authorize.load(Ordering::SeqCst), 0);
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn measure_release_post_operation_near_body_limit() {
        const LIMIT: usize = 16 * 1024 * 1024;
        let (context, _) = context();
        let load_size = 1024 * 1024 - 32;
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let mut state = 0x6d2b_79f5_u32;
        let mut loads = Vec::with_capacity(16);
        for _ in 0..16 {
            let load: String = (0..load_size)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    char::from(alphabet[(state as usize) % alphabet.len()])
                })
                .collect();
            loads.push(load);
        }
        let mut body = String::from(r#"{"ex-presence:input":{"charge":["#);
        for (index, load) in loads.iter().enumerate() {
            if index > 0 {
                body.push(',');
            }
            body.push('"');
            body.push_str(load);
            body.push('"');
        }
        body.push_str("]}}");
        let request = request(
            "/restconf/operations/ex-presence:lancer",
            HttpMethod::Post,
            body.as_bytes(),
            "application/yang-data+json",
        );
        assert!(request.body.len() <= LIMIT);
        for _ in 0..2 {
            let start = std::time::Instant::now();
            let response = process(&context, &request).await;
            let elapsed = start.elapsed();
            assert_eq!(
                response.status,
                204,
                "operation response: {}",
                String::from_utf8_lossy(&response.body)
            );
            println!(
                "PERF release RESTCONF POST target=16MiB request_bytes={} elapsed_ms={}",
                request.body.len(),
                elapsed.as_millis()
            );
        }
    }

    // exigence: RFC8040-3.3.2-MUST-1
    #[test]
    fn schema_server_enumerates_first_level_rpcs() {
        let source = r#"module ex-extra { yang-version 1.1; namespace "urn:ex:extra"; prefix e; rpc autre-rpc { input { leaf x { type string; } } } container c { action locale { } } }"#;
        let schema = nos_yang::context::ContextBuilder::new()
            .add_module_text(source, nos_yang::context::FormatSource::Yang)
            .expect("valid test module")
            .compile()
            .expect("valid test schema");
        let rpcs = schema.rpcs();
        assert_eq!(rpcs.len(), 1);
        assert_eq!(rpcs[0].module(), "ex-extra");
        assert_eq!(rpcs[0].name(), "autre-rpc");
    }

    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn xml_repeated_and_content_type_case_insensitive() {
        assert_eq!(
            xml_members("capability", &json!(["a", "b"])),
            "<capability>a</capability><capability>b</capability>"
        );
        assert!(content_type_json(
            "Application/Yang-Data+JSON; charset=utf-8"
        ));
        assert!(!content_type_json("application/yang-data+xml"));
    }

    // exigence: RFC8040-3.6.1-MUST-1
    #[test]
    fn detects_mandatory_in_containers_and_choices() {
        let source = r#"module ex-req { yang-version 1.1; namespace "urn:ex:req"; prefix r; rpc run { input { container nested { leaf required { type string; mandatory true; } } choice kind { mandatory true; case first { leaf selected { type string; } } } } } }"#;
        let schema = nos_yang::context::ContextBuilder::new()
            .add_module_text(source, nos_yang::context::FormatSource::Yang)
            .expect("valid test module")
            .compile()
            .expect("valid test schema");
        let input = schema.node("/ex-req:run/input").expect("input present");
        assert!(!super::mandatory_satisfied(input, &[]));
    }

    #[test]
    fn escape_xml_characters() {
        assert_eq!(xml_escape("a<&"), "a&lt;&amp;");
    }

    #[tokio::test]
    async fn truncated_json_body_returns_400_with_restconf_error() {
        for body in [
            b"[".as_slice(),
            b"{".as_slice(),
            b"{\"a\":".as_slice(),
            b"[1,".as_slice(),
        ] {
            let (context, _) = context();
            let response = process(
                &context,
                &request(
                    "/restconf/operations/ex-presence:lancer",
                    HttpMethod::Post,
                    body,
                    "application/yang-data+json",
                ),
            )
            .await;
            assert_eq!(response.status, 400);
            assert!(serde_json::from_slice::<serde_json::Value>(&response.body).is_ok());
        }
    }

    #[tokio::test]
    async fn operation_body_really_too_large_returns_413() {
        let (context, _) = context();
        let limits = ListenerLimits {
            message_max_size: 4,
            ..ListenerLimits::default()
        };
        let context = ListenersContext::new(
            Arc::clone(&context.core),
            Arc::clone(&context.authenticator),
            limits,
        );
        let response = process(
            &context,
            &request(
                "/restconf/operations/ex-presence:lancer",
                HttpMethod::Post,
                br#"{"ex-presence:input":{}}"#,
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(response.status, 413);
        assert!(serde_json::from_slice::<serde_json::Value>(&response.body).is_ok());
    }
}
