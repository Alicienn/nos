//! Acceptance tests of the MCP endpoint (`POST /mcp`, protocol revision `2026-07-28`):
//! transport rules, OAuth resource-server behaviour, runtime mode switching, tools and the
//! guarantee that the plan tools never apply anything.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, Response, StatusCode};
    use nos_connect::profile::EffectiveSettings;
    use nos_data::defaults::DefaultMode;
    use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
    use nos_data::path::DataPath;
    use nos_data::tree::{DataTree, IdDatastore};
    use nos_north::aaa::base64url_encode;
    use nos_north::aaa::cache::AaaCache;
    use nos_north::aaa::composite::{CompositeAuthenticator, CompositeConfig};
    use nos_north::aaa::oidc::{AllowedJwsAlg, OidcConfig, OidcVerifier};
    use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
    use nos_north::mcp::{McpMode, McpPolicy, McpRuntime, NoopMcpObserver};
    use nos_north::tls::{
        AccessAction, Authenticator, Core, Datastore, DeviceSummary, FutureCore, Identity,
        Listener, ListenerLimits, ListenersContext, Method, NorthCommitOptions, NorthPlan,
        NorthboundCommitResult, NorthboundModification, NorthboundTarget, ReadVersion,
    };
    use nos_store::engine::{CommitNumber, ConfigStored, DeviceId, Timestamp};
    use nos_store::history_log::CommitSummary;
    use nos_txn::plan::{ModificationTarget, compute_plan};
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use serde_json::{Value, json};

    const RESOURCE: &str = "https://nos.example.net:8888/mcp";
    const MODERN: &str = "2026-07-28";

    // ------------------------------------------------------------------ fake core

    const YANG: &str = r#"
        module ex-mcp {
          yang-version 1.1;
          namespace "urn:nos:test:mcp";
          prefix em;
          container box {
            description "Test container.";
            leaf hostname { type string; }
            leaf mtu { type uint16 { range "68..9000"; } }
          }
        }
    "#;

    struct McpCore {
        schema: Arc<YangContext>,
        running: Mutex<DataTree>,
        /// `without_effect` of every `apply_plan` call.
        applies: Mutex<Vec<bool>>,
    }

    fn unexpected<T: Send + 'static>() -> FutureCore<'static, T> {
        Box::pin(async {
            Err(NorthError::Usage {
                message: "unexpected call".to_owned(),
            })
        })
    }

    fn device(name: &str) -> DeviceId {
        DeviceId::new(name).expect("device id")
    }

    impl Core for McpCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(&self.schema)
        }
        fn schema_device(&self, _device: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            let schema = Arc::clone(&self.schema);
            Box::pin(async move { Ok(schema) })
        }
        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            Box::pin(async { Ok(vec![device("pe-paris"), device("secret-pe")]) })
        }
        fn list_inventory(&self, _identity: &Identity) -> FutureCore<'_, Vec<DeviceSummary>> {
            Box::pin(async {
                Ok(vec![
                    DeviceSummary {
                        id: device("pe-paris"),
                        address: Some("192.0.2.10".to_owned()),
                        port: Some(830),
                        profile: Some("cisco-iosxr".to_owned()),
                        sync: Some("in-sync".to_owned()),
                    },
                    DeviceSummary {
                        id: device("secret-pe"),
                        address: None,
                        port: None,
                        profile: None,
                        sync: None,
                    },
                ])
            })
        }
        fn read_config(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
            _target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let tree = self.running.lock().expect("lock").clone();
            Box::pin(async move { Ok(Some(tree)) })
        }
        fn read_state(
            &self,
            _identity: &Identity,
            _target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            Box::pin(async { Ok(None) })
        }
        fn prepare_plan(
            &self,
            _identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            let base = self.running.lock().expect("lock").clone();
            Box::pin(async move {
                let mut desired = base.clone();
                for m in modifications {
                    match m.target {
                        ModificationTarget::Wanted(tree) => desired = tree,
                        ModificationTarget::Edition(edition) => {
                            apply_edition(&mut desired, &edition, DefaultOperation::Merge)
                                .map_err(|e| NorthError::Data(Box::new(e)))?;
                        }
                    }
                }
                let stored = ConfigStored {
                    fingerprint_schema: base.fingerprint_schema(),
                    tree: base,
                    version: CommitNumber(1),
                };
                let settings = EffectiveSettings {
                    target: IdDatastore::Running,
                    acquire_lock: false,
                    validate: false,
                    deletion: Deletion::Delete,
                    default_operation: DefaultOperation::Merge,
                    defaults_mode: DefaultMode::Explicit,
                    read_filters: Vec::new(),
                    strict_read_schema: false,
                };
                let plan = compute_plan(&device("serveur"), &stored, &desired, &settings)
                    .map_err(|e| NorthError::Transaction(Box::new(e)))?;
                let empty = plan.is_empty();
                Ok(NorthPlan {
                    fingerprint: plan.fingerprint,
                    plan,
                    devices: Vec::new(),
                    empty,
                })
            })
        }
        fn prepare_candidate_plan(&self, _i: &Identity) -> FutureCore<'_, NorthPlan> {
            unexpected()
        }
        fn apply_plan(
            &self,
            _identity: &Identity,
            plan: &NorthPlan,
            options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            self.applies
                .lock()
                .expect("lock")
                .push(options.without_effect);
            let result = if options.without_effect {
                Ok(NorthboundCommitResult {
                    transaction: plan.plan.id,
                    queue_id: None,
                    version: None,
                    plan_text: Some(plan.plan.display()),
                })
            } else {
                Err(NorthError::Usage {
                    message: "a real apply reached the core".to_owned(),
                })
            };
            Box::pin(async move { result })
        }
        fn modify_candidate(
            &self,
            _i: &Identity,
            _m: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            unexpected()
        }
        fn validate(&self, _i: &Identity, _d: Datastore) -> FutureCore<'_, ()> {
            unexpected()
        }
        fn cancel_candidate(&self, _i: &Identity) -> FutureCore<'_, ()> {
            unexpected()
        }
        fn set_lock(&self, _i: &Identity, _d: Datastore) -> FutureCore<'_, ()> {
            unexpected()
        }
        fn release_lock(&self, _i: &Identity, _d: Datastore) -> FutureCore<'_, ()> {
            unexpected()
        }
        fn holding_lock(
            &self,
            _d: Datastore,
        ) -> FutureCore<'_, Option<nos_north::tls::NorthboundLock>> {
            Box::pin(async { Ok(None) })
        }
        fn session_terminated(&self, _s: u32) -> FutureCore<'_, ()> {
            Box::pin(async { Ok(()) })
        }
        fn confirm(&self, _i: &Identity, _p: Option<&str>) -> FutureCore<'_, ()> {
            unexpected()
        }
        fn cancel_confirmation(&self, _i: &Identity, _p: Option<&str>) -> FutureCore<'_, ()> {
            unexpected()
        }
        fn confirmation_state(
            &self,
        ) -> FutureCore<'_, Option<nos_north::tls::NorthConfirmationState>> {
            Box::pin(async { Ok(None) })
        }
        fn execute_operation(
            &self,
            _i: &Identity,
            _d: Option<&DeviceId>,
            _e: nos_data::codec_json::OperationTree,
        ) -> FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            unexpected()
        }
        fn source_module(&self, _n: &str, _r: Option<&str>) -> FutureCore<'_, String> {
            unexpected()
        }
        fn history_log(&self, _i: &Identity, _l: usize) -> FutureCore<'_, Vec<CommitSummary>> {
            Box::pin(async {
                Ok(vec![
                    CommitSummary {
                        number_value: CommitNumber(7),
                        author: "alice".to_owned(),
                        timestamp: Timestamp(1_700_000_000_000),
                        message: "restconf PATCH /restconf/data/ex-mcp:box".to_owned(),
                        devices: vec![device("pe-paris")],
                    },
                    CommitSummary {
                        number_value: CommitNumber(6),
                        author: "bob".to_owned(),
                        timestamp: Timestamp(1_699_000_000_000),
                        message: "hidden change".to_owned(),
                        devices: vec![device("secret-pe")],
                    },
                ])
            })
        }
        fn authorize(
            &self,
            _identity: &Identity,
            _action: AccessAction,
            target: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            match target {
                NorthboundTarget::Device { id, .. } if id.as_str() == "secret-pe" => {
                    Err(NorthError::Protocol {
                        error_type: ErrorType::Application,
                        label: ErrorLabel::AccessDenied,
                        path: None,
                        message: "access denied".to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    })
                }
                _ => Ok(()),
            }
        }
    }

    // ------------------------------------------------------------------ fake authenticator

    /// Opaque test tokens: `tok-read`, `tok-propose`, `tok-none` (no MCP scope), all issued for
    /// [`RESOURCE`] only.
    struct TokenAuth;

    fn denied() -> NorthError {
        NorthError::Authentication {
            reason: "denied".to_owned(),
        }
    }

    impl Authenticator for TokenAuth {
        fn verify_password(
            &self,
            _n: &str,
            _p: &str,
            _a: IpAddr,
            _l: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denied())
        }
        fn verify_public_key(
            &self,
            _n: &str,
            _k: &str,
            _a: IpAddr,
            _l: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denied())
        }
        fn identity_from_certificate(
            &self,
            _d: &[u8],
            _a: IpAddr,
            _l: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denied())
        }
        fn verify_bearer_for_audience(
            &self,
            token: &str,
            audience: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if audience != RESOURCE || listener != Listener::Mcp {
                return Err(denied());
            }
            let scopes: Vec<String> = match token {
                "tok-read" => vec!["nos:read".to_owned()],
                "tok-propose" => vec!["nos:propose".to_owned()],
                "tok-none" => vec!["openid".to_owned()],
                _ => return Err(denied()),
            };
            Ok(
                Identity::new_value("assistant", Method::Bearer, address, listener)
                    .with_scopes(scopes),
            )
        }
    }

    // ------------------------------------------------------------------ harness

    struct Harness {
        core: Arc<McpCore>,
        runtime: Arc<McpRuntime>,
        router: axum::Router,
    }

    fn policy(mode: McpMode) -> McpPolicy {
        McpPolicy {
            authorization_servers: vec!["https://idp.example/realms/noc".to_owned()],
            allowed_origins: vec!["https://chat.example".to_owned()],
            ..McpPolicy::new(mode, RESOURCE)
        }
    }

    fn harness(mode: McpMode) -> Harness {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .expect("yang")
                .compile()
                .expect("compile"),
        );
        let mut tree = DataTree::new(Arc::clone(&schema));
        tree.define_text(
            &DataPath::parse("/ex-mcp:box/hostname").expect("path"),
            "pe-paris-01",
        )
        .expect("define");
        let core = Arc::new(McpCore {
            schema,
            running: Mutex::new(tree),
            applies: Mutex::new(Vec::new()),
        });
        let runtime = Arc::new(McpRuntime::new(policy(mode), Arc::new(NoopMcpObserver)));
        let context = Arc::new(
            ListenersContext::new(
                Arc::clone(&core) as Arc<dyn Core>,
                Arc::new(TokenAuth),
                ListenerLimits::default(),
            )
            .with_mcp(Arc::clone(&runtime)),
        );
        Harness {
            core,
            runtime,
            router: nos_north::restconf::router(context),
        }
    }

    async fn send(router: &axum::Router, request: Request<Body>) -> (StatusCode, Response<Body>) {
        let service = hyper_util::service::TowerToHyperService::new(router.clone());
        let response = hyper::service::Service::call(&service, request)
            .await
            .expect("infallible");
        (response.status(), response)
    }

    async fn body_json(response: Response<Body>) -> Value {
        let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    fn header(response: &Response<Body>, name: &str) -> String {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    /// Modern request (`2026-07-28`) with mirrored headers.
    fn modern(token: Option<&str>, id: u64, method: &str, params: Value) -> Request<Body> {
        let mut params = params;
        if let Some(object) = params.as_object_mut() {
            object.insert(
                "_meta".to_owned(),
                json!({
                    "io.modelcontextprotocol/protocolVersion": MODERN,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" }
                }),
            );
        }
        let mut builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", method);
        if let Some(name) = params.get("name").and_then(Value::as_str) {
            builder = builder.header("mcp-name", name);
        }
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        builder.body(Body::from(body.to_string())).expect("request")
    }

    fn call(token: &str, tool: &str, arguments: Value) -> Request<Body> {
        modern(
            Some(token),
            9,
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )
    }

    async fn call_result(h: &Harness, token: &str, tool: &str, arguments: Value) -> Value {
        let (status, response) = send(&h.router, call(token, tool, arguments)).await;
        assert_eq!(status, StatusCode::OK, "{tool}");
        let body = body_json(response).await;
        assert_eq!(body["result"]["resultType"], json!("complete"), "{body}");
        body["result"].clone()
    }

    // ------------------------------------------------------------------ transport

    // disabled endpoint is invisible, and switches at runtime
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn disabled_endpoint_answers_404_and_mode_changes_without_restart() {
        let h = harness(McpMode::Disabled);
        let (status, _) = send(
            &h.router,
            modern(Some("tok-read"), 1, "server/discover", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let metadata = Request::builder()
            .uri("/.well-known/oauth-protected-resource/mcp")
            .body(Body::empty())
            .expect("request");
        assert_eq!(send(&h.router, metadata).await.0, StatusCode::NOT_FOUND);

        // Configuration reload (SIGHUP): enabled at once.
        h.runtime.set_policy(policy(McpMode::Read)).expect("policy");
        let (status, _) = send(
            &h.router,
            modern(Some("tok-read"), 2, "server/discover", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Operator kill switch (replicated override): disabled at once.
        h.runtime.set_override(Some(McpMode::Disabled));
        let (status, _) = send(
            &h.router,
            modern(Some("tok-read"), 3, "server/discover", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        h.runtime.set_override(None);
        let (status, _) = send(
            &h.router,
            modern(Some("tok-read"), 4, "server/discover", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // RFC 9728 section 3: protected resource metadata
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn protected_resource_metadata_is_served() {
        let h = harness(McpMode::Read);
        for uri in [
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource",
        ] {
            let request = Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request");
            let (status, response) = send(&h.router, request).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            let document = body_json(response).await;
            assert_eq!(document["resource"], json!(RESOURCE));
            assert_eq!(
                document["authorization_servers"],
                json!(["https://idp.example/realms/noc"])
            );
            assert_eq!(document["scopes_supported"], json!(["nos:read"]));
            assert_eq!(document["bearer_methods_supported"], json!(["header"]));
        }
    }

    // MCP 2026-07-28: WWW-Authenticate with resource_metadata
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn authentication_challenges() {
        let h = harness(McpMode::Read);
        let (status, response) = send(&h.router, modern(None, 1, "tools/list", json!({}))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            header(&response, "www-authenticate"),
            "Bearer resource_metadata=\"https://nos.example.net:8888/.well-known/oauth-protected-resource/mcp\", scope=\"nos:read\""
        );
        let (status, response) = send(
            &h.router,
            modern(Some("tok-forged"), 1, "tools/list", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(header(&response, "www-authenticate").contains("error=\"invalid_token\""));
        // A token without any MCP scope: step-up to the read scope.
        let (status, response) = send(
            &h.router,
            modern(Some("tok-none"), 1, "tools/list", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            header(&response, "www-authenticate")
                .starts_with("Bearer error=\"insufficient_scope\", scope=\"nos:read\"")
        );
    }

    // MCP 2026-07-28: POST only, Origin validation, header mirroring
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn transport_rules() {
        let h = harness(McpMode::Read);
        for verb in ["GET", "DELETE"] {
            let request = Request::builder()
                .method(verb)
                .uri("/mcp")
                .header("authorization", "Bearer tok-read")
                .body(Body::empty())
                .expect("request");
            let (status, response) = send(&h.router, request).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{verb}");
            assert_eq!(header(&response, "allow"), "POST");
        }
        let mut evil = modern(Some("tok-read"), 1, "tools/list", json!({}));
        evil.headers_mut()
            .insert("origin", "https://evil.example".parse().expect("origin"));
        assert_eq!(send(&h.router, evil).await.0, StatusCode::FORBIDDEN);
        let mut good = modern(Some("tok-read"), 1, "tools/list", json!({}));
        good.headers_mut()
            .insert("origin", "https://chat.example".parse().expect("origin"));
        assert_eq!(send(&h.router, good).await.0, StatusCode::OK);

        let mut mismatch = modern(Some("tok-read"), 1, "tools/list", json!({}));
        mismatch
            .headers_mut()
            .insert("mcp-method", "server/discover".parse().expect("value"));
        let (status, response) = send(&h.router, mismatch).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body_json(response).await["error"]["code"], json!(-32020));

        let mut future = modern(Some("tok-read"), 1, "tools/list", json!({}));
        future
            .headers_mut()
            .insert("mcp-protocol-version", "2099-01-01".parse().expect("value"));
        let (status, response) = send(&h.router, future).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], json!(-32022));
        assert_eq!(body["error"]["data"]["supported"][0], json!(MODERN));

        let (status, response) = send(
            &h.router,
            modern(Some("tok-read"), 5, "resources/list", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body_json(response).await["error"]["code"], json!(-32601));

        let mut text = modern(Some("tok-read"), 1, "tools/list", json!({}));
        text.headers_mut()
            .insert("content-type", "text/plain".parse().expect("value"));
        assert_eq!(
            send(&h.router, text).await.0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    }

    // MCP 2026-07-28: server/discover
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn discover_lists_versions_and_capabilities() {
        let h = harness(McpMode::Read);
        let (status, response) = send(
            &h.router,
            modern(Some("tok-read"), 1, "server/discover", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let body = body_json(response).await;
        let result = &body["result"];
        assert_eq!(body["id"], json!(1));
        assert_eq!(result["resultType"], json!("complete"));
        assert_eq!(result["supportedVersions"][0], json!(MODERN));
        assert_eq!(result["capabilities"]["tools"]["listChanged"], json!(false));
        assert!(result["ttlMs"].as_u64().is_some());
        assert_eq!(result["cacheScope"], json!("private"));
        assert!(
            result["instructions"]
                .as_str()
                .is_some_and(|t| t.contains("NEVER"))
        );
        assert_eq!(
            result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            json!("nos")
        );
    }

    // MCP 2026-07-28: legacy initialize, notifications, ping
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn legacy_clients_are_served() {
        let h = harness(McpMode::Read);
        let legacy = |body: Value| {
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header("authorization", "Bearer tok-read")
                .body(Body::from(body.to_string()))
                .expect("request")
        };
        let (status, response) = send(
            &h.router,
            legacy(json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "old", "version": "1"}}})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(response.headers().get("mcp-session-id").is_none());
        let body = body_json(response).await;
        assert_eq!(body["result"]["protocolVersion"], json!("2025-06-18"));
        assert_eq!(body["result"]["serverInfo"]["name"], json!("nos"));
        assert!(body["result"].get("resultType").is_none());

        let (status, _) = send(
            &h.router,
            legacy(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);

        let mut list = legacy(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
        list.headers_mut()
            .insert("mcp-protocol-version", "2025-06-18".parse().expect("value"));
        let (status, response) = send(&h.router, list).await;
        assert_eq!(status, StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["result"]["tools"].as_array().map(Vec::len), Some(9));

        let (status, response) = send(
            &h.router,
            legacy(json!({"jsonrpc": "2.0", "id": 2, "method": "ping"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body_json(response).await["result"], json!({}));
    }

    // MCP 2026-07-28: rate limit
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn per_user_rate_limit() {
        let h = harness(McpMode::Read);
        h.runtime
            .set_policy(McpPolicy {
                requests_per_minute: 1,
                burst: 2,
                ..policy(McpMode::Read)
            })
            .expect("policy");
        for id in 0..2 {
            let (status, _) = send(
                &h.router,
                modern(Some("tok-read"), id, "tools/list", json!({})),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }
        let (status, response) = send(
            &h.router,
            modern(Some("tok-read"), 3, "tools/list", json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            header(&response, "retry-after")
                .parse::<u64>()
                .is_ok_and(|s| s >= 1)
        );
    }

    // ------------------------------------------------------------------ tools

    // MCP 2026-07-28: mode-dependent list
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn tool_list_follows_the_mode() {
        let h = harness(McpMode::Propose);
        let names = |body: Value| -> Vec<String> {
            body["result"]["tools"]
                .as_array()
                .map(|tools| {
                    tools
                        .iter()
                        .filter_map(|t| t["name"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let (_, response) = send(
            &h.router,
            modern(Some("tok-read"), 1, "tools/list", json!({})),
        )
        .await;
        let all = names(body_json(response).await);
        assert_eq!(all.len(), 11);
        assert!(all.contains(&"nos_plan_change".to_owned()));
        h.runtime.set_override(Some(McpMode::Read));
        let (_, response) = send(
            &h.router,
            modern(Some("tok-read"), 2, "tools/list", json!({})),
        )
        .await;
        let read = names(body_json(response).await);
        assert_eq!(read.len(), 9);
        assert!(!read.iter().any(|n| n.starts_with("nos_plan_")));
    }

    // MCP 2026-07-28: structured results, NACM filtering
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn read_tools_return_structured_filtered_results() {
        let h = harness(McpMode::Read);
        let devices = call_result(&h, "tok-read", "nos_list_devices", json!({})).await;
        assert_eq!(devices["isError"], json!(false));
        let names: Vec<&str> = devices["structuredContent"]["devices"]
            .as_array()
            .map(|d| d.iter().filter_map(|d| d["name"].as_str()).collect())
            .unwrap_or_default();
        assert_eq!(names, ["pe-paris"]);
        assert_eq!(devices["content"][0]["type"], json!("text"));

        let data = call_result(
            &h,
            "tok-read",
            "nos_get_data",
            json!({"path": "ex-mcp:box"}),
        )
        .await;
        assert_eq!(data["isError"], json!(false), "{data}");
        assert_eq!(
            data["structuredContent"]["data"]["ex-mcp:box"]["hostname"],
            json!("pe-paris-01")
        );

        let commits = call_result(&h, "tok-read", "nos_list_commits", json!({})).await;
        let listed = commits["structuredContent"]["commits"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(listed.len(), 1, "commit on a hidden device must be hidden");
        assert_eq!(listed[0]["number"], json!(7));
        assert_eq!(listed[0]["time"], json!("2023-11-14T22:13:20Z"));

        let schema = call_result(
            &h,
            "tok-read",
            "nos_describe_schema",
            json!({"path": "ex-mcp:box/mtu"}),
        )
        .await;
        assert_eq!(schema["structuredContent"]["kind"], json!("leaf"));
        assert_eq!(schema["structuredContent"]["type"]["base"], json!("uint16"));
        assert_eq!(
            schema["structuredContent"]["type"]["range"],
            json!(["68..9000"])
        );

        // The alarm table is not connected to this core: a tool error, not a protocol error.
        let alarms = call_result(&h, "tok-read", "nos_list_alarms", json!({})).await;
        assert_eq!(alarms["isError"], json!(true));
    }

    // MCP 2026-07-28: input errors are tool execution errors
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn invalid_arguments_are_tool_errors_and_unknown_tools_protocol_errors() {
        let h = harness(McpMode::Read);
        for (tool, arguments) in [
            ("nos_get_data", json!({"path": "ex-mcp:box?dry-run=x"})),
            ("nos_get_data", json!({"unknown": 1})),
            ("nos_list_devices", json!({"limit": 0})),
            ("nos_check_sync", json!({})),
            ("nos_get_data", json!({"at_commit": 3, "content": "all"})),
        ] {
            let result = call_result(&h, "tok-read", tool, arguments.clone()).await;
            assert_eq!(result["isError"], json!(true), "{tool} {arguments}");
        }
        let (status, response) = send(&h.router, call("tok-read", "nos_apply", json!({}))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body_json(response).await["error"]["code"], json!(-32602));
    }

    // plan tools need the propose mode and scope, never apply
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn plan_change_previews_without_applying() {
        let h = harness(McpMode::Propose);
        let arguments = json!({
            "operation": "merge",
            "path": "ex-mcp:box",
            "value": {"ex-mcp:box": {"mtu": 9000}}
        });
        // Read scope only: step-up.
        let (status, response) = send(
            &h.router,
            call("tok-read", "nos_plan_change", arguments.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(header(&response, "www-authenticate").contains("scope=\"nos:propose\""));

        let plan = call_result(&h, "tok-propose", "nos_plan_change", arguments.clone()).await;
        assert_eq!(plan["isError"], json!(false), "{plan}");
        assert_eq!(plan["structuredContent"]["applied"], json!(false));
        assert_eq!(plan["structuredContent"]["operation"], json!("merge"));
        assert_eq!(*h.core.applies.lock().expect("lock"), vec![true]);
        // The configuration did not change.
        let data = call_result(
            &h,
            "tok-read",
            "nos_get_data",
            json!({"path": "ex-mcp:box"}),
        )
        .await;
        assert!(
            data["structuredContent"]["data"]["ex-mcp:box"]
                .get("mtu")
                .is_none()
        );

        // Out-of-range value: refused by validation, as a tool error.
        let invalid = call_result(
            &h,
            "tok-propose",
            "nos_plan_change",
            json!({"operation": "merge", "path": "ex-mcp:box",
                   "value": {"ex-mcp:box": {"mtu": 1}}}),
        )
        .await;
        assert_eq!(invalid["isError"], json!(true));

        // Mode lowered by the operator: the tool is refused even with the propose scope.
        h.runtime.set_override(Some(McpMode::Read));
        let refused = call_result(&h, "tok-propose", "nos_plan_change", arguments).await;
        assert_eq!(refused["isError"], json!(true));
        assert!(
            refused["content"][0]["text"]
                .as_str()
                .is_some_and(|t| t.contains("MCP mode"))
        );
        assert!(h.core.applies.lock().expect("lock").iter().all(|w| *w));
    }

    // ------------------------------------------------------------------ OIDC audience and scopes

    fn signed_token(key: &Ed25519KeyPair, claims: &Value) -> String {
        let header = base64url_encode(
            &serde_json::to_vec(&json!({"alg": "EdDSA", "typ": "JWT", "kid": "k1"})).expect("json"),
        );
        let payload = base64url_encode(&serde_json::to_vec(claims).expect("json"));
        let input = format!("{header}.{payload}");
        let signature = base64url_encode(key.sign(input.as_bytes()).as_ref());
        format!("{input}.{signature}")
    }

    // RFC 8707 section 2 and MCP 2026-07-28: audience-bound tokens, no token passthrough
    // exigence: BRIEF-SEC-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oidc_tokens_are_bound_to_the_mcp_resource_and_carry_scopes() {
        let key = Ed25519KeyPair::generate().expect("key");
        let jwks = json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": "k1",
            "x": base64url_encode(key.public_key().as_ref()),
        }]});
        let oidc = Arc::new(
            OidcVerifier::try_new(OidcConfig {
                issuer: "https://idp.example".to_owned(),
                jwks_uri: "https://idp.example/jwks".to_owned(),
                audience: "nos-restconf".to_owned(),
                ca_file: None,
                allowed_algorithms: vec![AllowedJwsAlg::EdDsa],
                username_claim: "preferred_username".to_owned(),
                groups_claims: vec!["groups".to_owned()],
                group_mapping: BTreeMap::new(),
                clock_skew_s: 30,
                http_timeout: Duration::from_secs(2),
                jwks_refresh: Duration::from_secs(300),
                jwks_unknown_kid_cooldown: Duration::from_secs(30),
            })
            .expect("oidc"),
        );
        oidc.seed_jwks_json(&serde_json::to_vec(&jwks).expect("json"))
            .expect("seed");
        let composite = Arc::new(
            CompositeAuthenticator::try_new_without_observer(
                CompositeConfig::default(),
                Arc::new(AaaCache::try_new(Duration::from_secs(60), 32).expect("cache")),
                Some(oidc),
                None,
                None,
                Arc::new(
                    nos_north::users::LocalAuthenticator::try_new(
                        Arc::new(std::sync::RwLock::new(nos_north::users::UserBase::empty())),
                        Vec::new(),
                        Duration::from_secs(60),
                        1,
                    )
                    .expect("local"),
                ),
            )
            .expect("composite"),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("now")
            .as_secs();
        let claims = |aud: Value, extra: Value| {
            let mut claims = json!({
                "iss": "https://idp.example", "aud": aud, "exp": now + 300, "iat": now,
                "preferred_username": "assistant"
            });
            if let (Some(c), Some(e)) = (claims.as_object_mut(), extra.as_object()) {
                c.extend(e.clone());
            }
            claims
        };
        let ip: IpAddr = [192, 0, 2, 7].into();
        let verify = |token: String, audience: Option<&'static str>| {
            let auth = Arc::clone(&composite);
            tokio::task::spawn_blocking(move || match audience {
                Some(audience) => {
                    auth.verify_bearer_for_audience(&token, audience, ip, Listener::Mcp)
                }
                None => auth.verify_bearer(&token, ip, Listener::Restconf),
            })
        };

        let mcp_token = signed_token(
            &key,
            &claims(json!(RESOURCE), json!({"scope": "openid nos:read"})),
        );
        let identity = verify(mcp_token.clone(), Some(RESOURCE))
            .await
            .expect("join")
            .expect("MCP token accepted");
        assert_eq!(identity.name, "assistant");
        assert_eq!(identity.listener, Listener::Mcp);
        assert_eq!(
            identity.scopes(),
            ["nos:read".to_owned(), "openid".to_owned()]
        );
        // Cache hit keeps the scopes.
        let cached = verify(mcp_token.clone(), Some(RESOURCE))
            .await
            .expect("join")
            .expect("cached");
        assert_eq!(cached.scopes(), identity.scopes());
        // An MCP token is not accepted by RESTCONF (other audience), and vice versa.
        assert!(verify(mcp_token, None).await.expect("join").is_err());
        let restconf_token = signed_token(&key, &claims(json!("nos-restconf"), json!({})));
        assert!(
            verify(restconf_token.clone(), None)
                .await
                .expect("join")
                .is_ok()
        );
        assert!(
            verify(restconf_token, Some(RESOURCE))
                .await
                .expect("join")
                .is_err()
        );
        // `scp` array form, audience in an array.
        let array_token = signed_token(
            &key,
            &claims(json!(["other", RESOURCE]), json!({"scp": ["nos:propose"]})),
        );
        let identity = verify(array_token, Some(RESOURCE))
            .await
            .expect("join")
            .expect("array audience");
        assert_eq!(identity.scopes(), ["nos:propose".to_owned()]);
    }
}
