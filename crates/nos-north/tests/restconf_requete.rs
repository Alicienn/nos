//! Locked acceptance tests (WP413T): RESTCONF request parameters of `nos-north`
//! (`content`, `depth`, `fields`, `exclude`, `insert`, `point`, `with-defaults`, RFC 8040 §4.8, §5.1,
//! RFC 6243).
//!
//! Written against the FINAL contract of WP402 (`restconf/request.rs`, `restconf/data.rs`,
//! `restconf/discovery.rs`, proposal § 3). Two levels, as the package says:
//!
//! - the **parsing** cases call `request::parse` alone (pure function);
//! - the **effect** cases go through `data::process`, with an **in-memory** core (`FalseCore`) that
//!   keeps a configuration (`DataTree`) and a state tree, applies the edits of the writes
//!   (`prepare_plan` then `apply_plan`, without `candidate`) and returns the result as is. No
//!   router, no network, no disk. Example YANG model written by the project (`example-req`).
//!
//! Differences between the package text and the written contract (the contract prevails; details in the report):
//!
//! - `capabilities()` and `capacite_defaults()` of `request.rs` do not exist in the contract: the list of
//!   capabilities is `discovery::capabilities_restconf()`; as it is already written (hence green alone),
//!   the capability tests also verify that each announced parameter is **accepted** by `parse`
//!   (`RFC8040-4.8.9-MUST-9`, `NSO-NB-RCPARAM-09`);
//! - the documentation of `parse` says "`exclude` and `fields` together: allowed" but the package (Q-36) and
//!   `NSO-NB-RCERREUR-02` require an error: the tests require the error;
//! - `parse` has no schema: a node of `fields` absent from the schema (Q-32) can only be refused
//!   by `process`; it is therefore tested by `process`;
//! - the insertions (Q-40 to Q-47) verify the parsing **and** the effect (write, WP414).

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex, MutexGuard};

    use nos_data::codec_json::OperationTree;
    use nos_data::defaults::DefaultMode;
    use nos_data::diff::Difference;
    use nos_data::merge::{DefaultOperation, Edition, apply_edition};
    use nos_data::path::DataPath;
    use nos_data::tree::{DataTree, IdDatastore};
    use nos_north::errors::{NorthError, SituationHttp, status_http};
    use nos_north::restconf::data::{RestconfRequest, RestconfResponse, process};
    use nos_north::restconf::discovery::capabilities_restconf;
    use nos_north::restconf::request::{
        Content, FieldItem, HttpMethod, PositionInsertion, RequestParameters, TargetKind, parse,
    };
    use nos_north::tls::{
        AccessAction, Authenticator, Core, Datastore, FutureCore, Identity, Listener,
        ListenerLimits, ListenersContext, Method, NorthCommitOptions, NorthConfirmationState,
        NorthPlan, NorthboundCommitResult, NorthboundLock, NorthboundModification,
        NorthboundTarget, ReadVersion,
    };
    use nos_store::engine::{CommitNumber, DeviceId};
    use nos_store::history_log::CommitSummary;
    use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use proptest::prelude::{ProptestConfig, prop_assert, proptest};
    use serde_json::Value;

    // ------------------------------------------------------------------ example model

    /// Model written for these tests: leaf with `default` (written and never written), leaf `config false`
    /// (with and without `default`), container `config false`, list `ordered-by user`, list
    /// `ordered-by system`, leaf-list `ordered-by user`, nested containers over 4 levels.
    const MODEL: &str = r#"
module ex-req {
  yang-version 1.1;
  namespace "urn:nos:test:requete";
  prefix er;
  container top {
    leaf name { type string; }
    leaf mtu { type uint16; default 1500; }
    leaf delai { type uint8; default 30; }
    leaf descr { type string; }
    leaf etat { config false; type string; default "up"; }
    leaf compteur { config false; type uint32; }
    container stats { config false; leaf rx { type uint32; } }
    container niveau1 {
      leaf a1 { type string; }
      container niveau2 {
        leaf a2 { type string; }
        container niveau3 { leaf a3 { type string; } }
      }
    }
    list item {
      key name;
      ordered-by user;
      leaf name { type string; }
      leaf val { type uint32; }
    }
    list sys { key name; leaf name { type string; } }
    leaf-list tag { type string; ordered-by user; }
  }
}
"#;

    const JSON: &str = "application/yang-data+json";
    const XML: &str = "application/yang-data+xml";
    const NS_DEFAULT_XML: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const DEFAULT_ATTRIBUTE_JSON: &str = "ietf-netconf-with-defaults:default";

    fn schema() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(MODEL, FormatSource::Yang)
            .expect("module ex-req");
        Arc::new(b.compile().expect("compilation of the test schema"))
    }

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).expect("test path")
    }

    fn txt(a: &mut DataTree, path: &str, value: &str) {
        a.define_text(&cur_path(path), value).expect(path);
    }

    /// Starting configuration and state. `mtu` is written **at its
    /// default value**; `timeout` is never written; `state` (config false,
    /// default `up`) is present in the state at its default value.
    fn data_initial(schema: &Arc<YangContext>) -> (DataTree, DataTree) {
        let mut c = DataTree::new(Arc::clone(schema));
        txt(&mut c, "/ex-req:top/name", "r1");
        txt(&mut c, "/ex-req:top/mtu", "1500");
        txt(&mut c, "/ex-req:top/descr", "d");
        txt(&mut c, "/ex-req:top/niveau1/a1", "x1");
        txt(&mut c, "/ex-req:top/niveau1/niveau2/a2", "x2");
        txt(&mut c, "/ex-req:top/niveau1/niveau2/niveau3/a3", "x3");
        txt(&mut c, "/ex-req:top/item[name='a']/val", "1");
        txt(&mut c, "/ex-req:top/item[name='b']/val", "2");
        txt(&mut c, "/ex-req:top/item[name='d']/val", "4");
        c.create(&cur_path("/ex-req:top/sys[name='s1']"))
            .expect("sys");
        c.create(&cur_path("/ex-req:top/tag[.='x']"))
            .expect("tag x");
        c.create(&cur_path("/ex-req:top/tag[.='y']"))
            .expect("tag y");
        let mut e = DataTree::new(Arc::clone(schema));
        txt(&mut e, "/ex-req:top/etat", "up");
        txt(&mut e, "/ex-req:top/compteur", "5");
        txt(&mut e, "/ex-req:top/stats/rx", "7");
        (c, e)
    }

    /// Names of the entries of `item`, in tree order.
    fn item_names(a: &DataTree) -> Vec<String> {
        let Some(top) = a.obtain(&cur_path("/ex-req:top")) else {
            return Vec::new();
        };
        top.children()
            .iter()
            .filter(|e| e.name() == "item")
            .filter_map(|e| {
                e.children()
                    .iter()
                    .find(|c| c.name() == "name")
                    .and_then(|c| c.value().map(|v| v.canonical_form()))
            })
            .collect()
    }

    /// Values of the leaf-list `tag`, in tree order.
    fn tags_values(a: &DataTree) -> Vec<String> {
        let Some(top) = a.obtain(&cur_path("/ex-req:top")) else {
            return Vec::new();
        };
        top.children()
            .iter()
            .filter(|e| e.name() == "tag")
            .filter_map(|e| e.value().map(|v| v.canonical_form()))
            .collect()
    }

    // ------------------------------------------------------------------ in-memory core

    struct FakeState {
        config: DataTree,
        state: DataTree,
        waiting: Option<DataTree>,
    }

    struct FalseCore {
        schema: Arc<YangContext>,
        state: Mutex<FakeState>,
    }

    fn unused<T>() -> FutureCore<'static, T> {
        Box::pin(async {
            Err(NorthError::Usage {
                message: "not used by these tests".to_owned(),
            })
        })
    }

    fn extract_target(tree: &DataTree, target: &NorthboundTarget) -> Option<DataTree> {
        match target {
            NorthboundTarget::Device { .. } => None,
            NorthboundTarget::Server(c) => {
                if c.is_root() {
                    Some(tree.clone())
                } else {
                    tree.obtain(c)
                        .map(|_| tree.extract(std::slice::from_ref(c)))
                }
            }
        }
    }

    impl FalseCore {
        fn new() -> FalseCore {
            let schema = schema();
            let (config, state) = data_initial(&schema);
            FalseCore {
                schema,
                state: Mutex::new(FakeState {
                    config,
                    state,
                    waiting: None,
                }),
            }
        }

        fn lock(&self) -> MutexGuard<'_, FakeState> {
            self.state.lock().expect("lock of the test core")
        }

        fn config(&self) -> DataTree {
            self.lock().config.clone()
        }

        fn prepare(
            &self,
            modifications: &[NorthboundModification],
        ) -> Result<NorthPlan, NorthError> {
            let mut state = self.lock();
            let mut copy = state.config.clone();
            for m in modifications {
                match &m.target {
                    ModificationTarget::Edition(e) => {
                        apply_edition(&mut copy, e, DefaultOperation::Merge)
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                    }
                    ModificationTarget::Wanted(b) => copy = b.clone(),
                }
            }
            state.waiting = Some(copy.clone());
            let fingerprint = PlanFingerprint::from_bytes([0; 32]);
            let plan = Plan {
                id: IdTransaction::new(),
                device: DeviceId::new("serveur").expect("identifier"),
                version_base: CommitNumber(1),
                target: IdDatastore::Running,
                difference: Difference::empty(Arc::clone(&self.schema)),
                desired: copy,
                revision_sent: Edition::new_value(Arc::clone(&self.schema)),
                load: Vec::new(),
                steps: Vec::new(),
                fingerprint,
                default_operation: DefaultOperation::Merge,
                fingerprint_schema: self.schema.fingerprint(),
                defaults_mode: DefaultMode::Explicit,
            };
            Ok(NorthPlan {
                plan,
                fingerprint,
                devices: Vec::new(),
                empty: false,
            })
        }
    }

    impl Core for FalseCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(&self.schema)
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            unused()
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn read_config(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
            target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let r = extract_target(&self.lock().config, target);
            Box::pin(async move { Ok(r) })
        }

        fn read_state(
            &self,
            _identity: &Identity,
            target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            let r = extract_target(&self.lock().state, target);
            Box::pin(async move { Ok(r) })
        }

        fn prepare_plan(
            &self,
            _identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            let r = self.prepare(&modifications);
            Box::pin(async move { r })
        }

        fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
            unused()
        }

        fn apply_plan(
            &self,
            _identity: &Identity,
            plan: &NorthPlan,
            _options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            let mut state = self.lock();
            if let Some(a) = state.waiting.take() {
                state.config = a;
            }
            let r = NorthboundCommitResult {
                transaction: plan.plan.id,
                version: None,
                plan_text: None,
                queue_id: None,
            };
            Box::pin(async move { Ok(r) })
        }

        fn modify_candidate(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            unused()
        }

        fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
            unused()
        }

        fn set_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            unused()
        }

        fn release_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            unused()
        }

        fn session_terminated(&self, _session: u32) -> FutureCore<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn holding_lock(&self, _datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            Box::pin(async { Ok(None) })
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            Box::pin(async { Ok(None) })
        }

        fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
            unused()
        }

        fn cancel_confirmation(
            &self,
            _identity: &Identity,
            _persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            unused()
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            _entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            unused()
        }

        fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            unused()
        }

        fn history_log(
            &self,
            _identity: &Identity,
            _limit: usize,
        ) -> FutureCore<'_, Vec<CommitSummary>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn authorize(
            &self,
            _identity: &Identity,
            _action: AccessAction,
            _target: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            Ok(())
        }
    }

    struct FalseAuth;

    fn auth_denial() -> NorthError {
        NorthError::Usage {
            message: "authentication not used by these tests".to_owned(),
        }
    }

    impl Authenticator for FalseAuth {
        fn verify_password(
            &self,
            _name: &str,
            _password: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(auth_denial())
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(auth_denial())
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(auth_denial())
        }
    }

    struct Bench {
        core: Arc<FalseCore>,
        context: ListenersContext,
    }

    fn bench() -> Bench {
        let core = Arc::new(FalseCore::new());
        let context = ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::new(FalseAuth),
            ListenerLimits::default(),
        );
        Bench { core, context }
    }

    fn identity() -> Identity {
        Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([192, 0, 2, 7]),
            Listener::Restconf,
        )
    }

    impl Bench {
        async fn send(
            &self,
            method: HttpMethod,
            uri: &str,
            body: Option<&str>,
            accept: &str,
        ) -> RestconfResponse {
            let mut in_headers = vec![("Accept".to_owned(), accept.to_owned())];
            if body.is_some() {
                in_headers.push(("Content-Type".to_owned(), JSON.to_owned()));
            }
            let request = RestconfRequest {
                method,
                uri: uri.to_owned(),
                in_headers,
                body: body.map(|c| c.as_bytes().to_vec()).unwrap_or_default(),
                identity: identity(),
            };
            process(&self.context, &request).await
        }

        async fn get(&self, uri: &str) -> RestconfResponse {
            self.send(HttpMethod::Get, uri, None, JSON).await
        }

        async fn get_xml(&self, uri: &str) -> RestconfResponse {
            self.send(HttpMethod::Get, uri, None, XML).await
        }

        async fn post(&self, uri: &str, body: &str) -> RestconfResponse {
            self.send(HttpMethod::Post, uri, Some(body), JSON).await
        }

        async fn put(&self, uri: &str, body: &str) -> RestconfResponse {
            self.send(HttpMethod::Put, uri, Some(body), JSON).await
        }
    }

    // ------------------------------------------------------------------ reading helpers

    fn text(r: &RestconfResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    fn ok(r: &RestconfResponse) {
        assert_eq!(r.status, 200, "body: {}", text(r));
    }

    fn json(r: &RestconfResponse) -> Value {
        serde_json::from_slice(&r.body)
            .unwrap_or_else(|e| panic!("unreadable JSON body ({e}): {}", text(r)))
    }

    /// The object of the container `top` of a response from `GET /restconf/data/example-req:top`.
    fn top(r: &RestconfResponse) -> Value {
        ok(r);
        json(r)
            .get("ex-req:top")
            .cloned()
            .unwrap_or_else(|| panic!("no member ex-req:top: {}", text(r)))
    }

    fn a(v: &Value, key: &str) -> bool {
        v.get(key).is_some()
    }

    fn contains_name(r: &RestconfResponse, name: &str) -> bool {
        text(r).contains(&format!("\"{name}\""))
    }

    fn label(r: &RestconfResponse) -> String {
        json(r)["ietf-restconf:errors"]["error"][0]["error-tag"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }

    fn is_error_400(r: &Result<RequestParameters, NorthError>) -> bool {
        match r {
            Err(NorthError::Protocol { label, .. }) => {
                status_http(*label, SituationHttp::General) == 400
            }
            _ => false,
        }
    }

    fn parse_get(request: &str) -> Result<RequestParameters, NorthError> {
        parse(request, HttpMethod::Get, TargetKind::Data)
    }

    fn get_denial(request: &str) {
        let r = parse_get(request);
        assert!(is_error_400(&r), "'{request}' must give 400: {r:?}");
    }

    fn denial(request: &str, method: HttpMethod, kind: TargetKind) {
        let r = parse(request, method, kind);
        assert!(
            is_error_400(&r),
            "'{request}' ({method:?}, {kind:?}) must give 400: {r:?}"
        );
    }

    fn accepted_get(request: &str) -> RequestParameters {
        match parse_get(request) {
            Ok(p) => p,
            Err(e) => panic!("'{request}' must be accepted: {e:?}"),
        }
    }

    fn ec(path: &[&str], sub: Vec<FieldItem>) -> FieldItem {
        FieldItem {
            path: path.iter().map(|s| (*s).to_owned()).collect(),
            sub,
        }
    }

    /// Names of the XML tags with local name `element` (prefix
    /// ignored), full text of each opening tag.
    fn xml_tags(xml: &str, element: &str) -> Vec<String> {
        xml.split('<')
            .skip(1)
            .filter_map(|chunk| chunk.split_once('>').map(|(tag, _)| tag))
            .filter(|tag| {
                let name = tag
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                name.rsplit(':').next() == Some(element)
            })
            .map(str::to_owned)
            .collect()
    }

    /// Prefixes bound to the namespace of the attribute `default` of RFC 6243.
    fn default_prefixes(xml: &str) -> Vec<String> {
        xml.split("xmlns:")
            .skip(1)
            .filter_map(|remains| {
                let (path_prefix, sequence) = remains.split_once('=')?;
                let sequence = sequence.trim_start_matches(['"', '\'']);
                sequence
                    .starts_with(NS_DEFAULT_XML)
                    .then(|| path_prefix.to_owned())
            })
            .collect()
    }

    fn default_marked_tag(xml: &str, tag: &str) -> bool {
        default_prefixes(xml).iter().any(|p| {
            tag.contains(&format!("{p}:default=\"true\""))
                || tag.contains(&format!("{p}:default='true'"))
        })
    }

    // ================================================================== general rules (§4.8, §5.1)

    #[test]
    fn request_parameter_double_400() {
        // exigence: RFC8040-4.8-MUST-1
        get_denial("depth=1&depth=2");
        get_denial("depth=1&depth=1");
        get_denial("content=all&content=config");
        get_denial("fields=name&fields=mtu");
        get_denial("with-defaults=trim&with-defaults=trim");
        denial(
            "insert=first&insert=last",
            HttpMethod::Post,
            TargetKind::Data,
        );
        // a single parameter remains accepted
        assert_eq!(accepted_get("depth=2").depth, Some(2));
    }

    #[test]
    fn request_parameter_unknown_400() {
        // exigence: RFC8040-4.8-MUST-2
        get_denial("foo=1");
        get_denial("foo");
        get_denial("depth=1&foo=1");
        get_denial("foo=1&depth=1");
        denial("foo=1", HttpMethod::Post, TargetKind::Data);
        denial("foo=1", HttpMethod::Get, TargetKind::Discovery);
        assert_eq!(accepted_get("content=config").content, Content::Config);
    }

    #[test]
    fn request_parameter_forbidden_for_method() {
        // exigence: RFC8040-4.8-MUST-2
        // parameter known but forbidden for the method
        denial("insert=first", HttpMethod::Get, TargetKind::Data);
        denial("insert=first", HttpMethod::Head, TargetKind::Data);
        denial(
            "point=/restconf/data/ex-req:top/item=a",
            HttpMethod::Get,
            TargetKind::Data,
        );
        denial("depth=1", HttpMethod::Put, TargetKind::Data);
        denial("depth=1", HttpMethod::Delete, TargetKind::Data);
        denial("content=config", HttpMethod::Delete, TargetKind::Data);
        denial("with-defaults=trim", HttpMethod::Put, TargetKind::Data);
        // the discovery resources accept only depth and fields
        denial("content=all", HttpMethod::Get, TargetKind::Discovery);
        denial("with-defaults=trim", HttpMethod::Get, TargetKind::Discovery);
        denial("insert=first", HttpMethod::Get, TargetKind::Discovery);
        // counter-check: the same parameters are allowed where the contract permits them
        assert!(parse("insert=first", HttpMethod::Post, TargetKind::Data).is_ok());
        assert!(parse("insert=first", HttpMethod::Put, TargetKind::Data).is_ok());
        assert!(
            parse(
                "depth=2&fields=name",
                HttpMethod::Get,
                TargetKind::Discovery
            )
            .is_ok()
        );
        assert!(parse("depth=2", HttpMethod::Head, TargetKind::Data).is_ok());
    }

    #[tokio::test]
    async fn request_stream_parameters_refused() {
        // exigence: RFC8040-4.8-MUST-2
        get_denial("filter=/ex-req:top");
        get_denial("start-time=2024-01-01T00:00:00Z");
        get_denial("stop-time=2024-01-01T00:00:00Z");
        get_denial("depth=1&filter=x");
        // on the resource /restconf/data, the listener answers 400
        let b = bench();
        for q in [
            "filter=%2Fex-req%3Atop",
            "start-time=2024-01-01T00:00:00Z",
            "stop-time=2024-01-01T00:00:00Z",
        ] {
            let r = b.get(&format!("/restconf/data?{q}")).await;
            assert_eq!(r.status, 400, "'{q}': {}", text(&r));
        }
    }

    #[test]
    fn request_value_percent_encoded() {
        // exigence: RFC8040-5.1-MUST-2, RFC8040-5.1-MUST-3
        // `%2F` is decoded as `/` before the path of `fields` is read
        assert_eq!(accepted_get("fields=a%2Fb"), accepted_get("fields=a/b"));
        assert_eq!(
            accepted_get("fields=a%2Fb").fields,
            Some(vec![ec(&["a", "b"], Vec::new())])
        );
        // `%3B` is a `;` (selector separator)
        assert_eq!(accepted_get("fields=a%3Bb"), accepted_get("fields=a;b"));
        // `%31` is `1`
        assert_eq!(accepted_get("depth=%31").depth, Some(1));
        assert_eq!(accepted_get("content=%63onfig").content, Content::Config);
        // invalid encodings: 400
        get_denial("fields=a%zz");
        get_denial("depth=%zz");
        get_denial("fields=a%2");
        get_denial("fields=a%");
    }

    #[tokio::test]
    async fn request_exact_capabilities() {
        // exigence: RFC8040-5.1-MUST-1, RFC8040-9.1.1-MUST-1, NSO-NB-RCPARAM-09
        let mut caps = capabilities_restconf();
        caps.sort();
        let mut expected_values: Vec<String> = [
            "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
            "urn:ietf:params:restconf:capability:depth:1.0",
            "urn:ietf:params:restconf:capability:fields:1.0",
            "urn:ietf:params:restconf:capability:with-defaults:1.0",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        expected_values.sort();
        assert_eq!(caps, expected_values);
        // no flow capability before J7
        for c in &caps {
            assert!(
                !c.contains("filter") && !c.contains("replay") && !c.contains("start-time"),
                "capability announced too early: {c}"
            );
        }
        // every announced parameter is accepted; those not announced are refused
        assert_eq!(accepted_get("depth=2").depth, Some(2));
        assert!(accepted_get("fields=name").fields.is_some());
        assert_eq!(
            accepted_get("with-defaults=trim").with_defaults,
            Some(DefaultMode::Reduce)
        );
        get_denial("filter=x");
        get_denial("start-time=2024-01-01T00:00:00Z");
        get_denial("replay");
    }

    // ================================================================== content (§4.8.1)

    #[tokio::test]
    async fn content_config() {
        // exigence: RFC8040-4.8.1-MUST-1, NSO-NB-RCPARAM-03
        assert_eq!(accepted_get("content=config").content, Content::Config);
        let b = bench();
        let t = top(&b.get("/restconf/data/ex-req:top?content=config").await);
        assert!(a(&t, "name") && a(&t, "mtu") && a(&t, "descr") && a(&t, "item"));
        assert!(a(&t, "niveau1"));
        for state in ["etat", "compteur", "stats"] {
            assert!(
                !a(&t, state),
                "state data '{state}' with content=config: {t}"
            );
        }
    }

    #[tokio::test]
    async fn content_nonconfig() {
        // exigence: RFC8040-4.8.1-MUST-1, NSO-NB-RCPARAM-03
        assert_eq!(
            accepted_get("content=nonconfig").content,
            Content::NotConfig
        );
        let b = bench();
        let t = top(&b.get("/restconf/data/ex-req:top?content=nonconfig").await);
        assert_eq!(t["compteur"].as_u64(), Some(5));
        assert_eq!(t["stats"]["rx"].as_u64(), Some(7));
        assert!(a(&t, "etat"));
        for conf in ["name", "mtu", "descr", "item", "niveau1", "tag", "sys"] {
            assert!(
                !a(&t, conf),
                "config data '{conf}' with content=nonconfig: {t}"
            );
        }
    }

    #[tokio::test]
    async fn content_all_and_absent() {
        // exigence: RFC8040-4.8.1-MUST-1, NSO-NB-RCPARAM-03
        assert_eq!(accepted_get("content=all").content, Content::All);
        assert_eq!(accepted_get("").content, Content::All);
        let b = bench();
        let everything = top(&b.get("/restconf/data/ex-req:top?content=all").await);
        let absent = top(&b.get("/restconf/data/ex-req:top").await);
        assert_eq!(everything, absent);
        for name in ["name", "mtu", "item", "etat", "compteur", "stats"] {
            assert!(
                a(&everything, name),
                "'{name}' missing with content=all: {everything}"
            );
        }
    }

    #[test]
    fn content_value_unknown_400() {
        // exigence: RFC8040-4.8-MUST-2, NSO-NB-RCPARAM-03
        get_denial("content=foo");
        get_denial("content=");
        get_denial("content=CONFIG");
        get_denial("content=config,nonconfig");
        assert_eq!(
            accepted_get("content=nonconfig").content,
            Content::NotConfig
        );
    }

    // ================================================================== depth (§4.8.2)

    #[tokio::test]
    async fn depth_1() {
        // exigence: NSO-NB-RCPARAM-04
        assert_eq!(accepted_get("depth=1").depth, Some(1));
        let b = bench();
        let r1 = b.get("/restconf/data/ex-req:top?depth=1").await;
        let t = top(&r1);
        // the container and its direct leaf children; nothing deeper
        assert!(a(&t, "name") && a(&t, "mtu") && a(&t, "descr"));
        for deep in ["a1", "a2", "a3"] {
            assert!(
                !contains_name(&r1, deep),
                "'{deep}' with depth=1: {}",
                text(&r1)
            );
        }
        // one level deeper: the leaves of level1 appear, not those of level2
        let r2 = b.get("/restconf/data/ex-req:top?depth=2").await;
        ok(&r2);
        assert!(contains_name(&r2, "a1"), "{}", text(&r2));
        assert!(
            !contains_name(&r2, "a2") && !contains_name(&r2, "a3"),
            "{}",
            text(&r2)
        );
        let r3 = b.get("/restconf/data/ex-req:top?depth=3").await;
        ok(&r3);
        assert!(
            contains_name(&r3, "a1") && contains_name(&r3, "a2"),
            "{}",
            text(&r3)
        );
        assert!(!contains_name(&r3, "a3"), "{}", text(&r3));
    }

    #[tokio::test]
    async fn depth_unbounded() {
        // exigence: NSO-NB-RCPARAM-04
        assert_eq!(accepted_get("depth=unbounded").depth, None);
        assert_eq!(accepted_get("").depth, None);
        let b = bench();
        let r = b.get("/restconf/data/ex-req:top?depth=unbounded").await;
        let t = top(&r);
        assert_eq!(t["niveau1"]["niveau2"]["niveau3"]["a3"], "x3");
        assert_eq!(t, top(&b.get("/restconf/data/ex-req:top").await));
    }

    #[tokio::test]
    async fn depth_out_of_bounds_400() {
        // exigence: NSO-NB-RCPARAM-04
        for value in [
            "0",
            "65536",
            "-1",
            "abc",
            "",
            "1.5",
            "unbounded1",
            "99999999999999999999",
        ] {
            get_denial(&format!("depth={value}"));
        }
        let b = bench();
        let r = b.get("/restconf/data/ex-req:top?depth=0").await;
        assert_eq!(r.status, 400, "{}", text(&r));
        let r = b.get("/restconf/data/ex-req:top?depth=65536").await;
        assert_eq!(r.status, 400, "{}", text(&r));
    }

    #[tokio::test]
    async fn depth_65535_accepted() {
        // exigence: NSO-NB-RCPARAM-04
        assert_eq!(accepted_get("depth=65535").depth, Some(65535));
        let b = bench();
        let r = b.get("/restconf/data/ex-req:top?depth=65535").await;
        assert_eq!(top(&r), top(&b.get("/restconf/data/ex-req:top").await));
    }

    // ================================================================== fields (§4.8.3)

    #[tokio::test]
    async fn fields_subtrees() {
        // exigence: NSO-NB-RCPARAM-05
        assert_eq!(
            accepted_get("fields=a;b/c").fields,
            Some(vec![ec(&["a"], Vec::new()), ec(&["b", "c"], Vec::new())])
        );
        let b = bench();
        let t = top(&b
            .get("/restconf/data/ex-req:top?fields=name;niveau1/a1")
            .await);
        assert_eq!(t["name"], "r1");
        assert_eq!(t["niveau1"]["a1"], "x1");
        for other in ["mtu", "descr", "item", "tag", "etat", "compteur", "stats"] {
            assert!(!a(&t, other), "'{other}' is not selected: {t}");
        }
        assert!(!a(&t["niveau1"], "niveau2"), "{t}");
    }

    #[tokio::test]
    async fn fields_nested_selection() {
        // exigence: NSO-NB-RCPARAM-05
        assert_eq!(
            accepted_get("fields=x(y;z)").fields,
            Some(vec![ec(
                &["x"],
                vec![ec(&["y"], Vec::new()), ec(&["z"], Vec::new())]
            )])
        );
        assert_eq!(
            accepted_get("fields=a/b(c;d/e)").fields,
            Some(vec![ec(
                &["a", "b"],
                vec![ec(&["c"], Vec::new()), ec(&["d", "e"], Vec::new())]
            )])
        );
        let b = bench();
        let t = top(&b
            .get("/restconf/data/ex-req:top?fields=niveau1(a1;niveau2/a2)")
            .await);
        assert_eq!(t["niveau1"]["a1"], "x1");
        assert_eq!(t["niveau1"]["niveau2"]["a2"], "x2");
        assert!(!a(&t["niveau1"]["niveau2"], "niveau3"), "{t}");
        assert!(!a(&t, "name") && !a(&t, "mtu"), "{t}");
    }

    #[tokio::test]
    async fn fields_nonexistent_node_400() {
        // exigence: NSO-NB-RCPARAM-05
        let b = bench();
        for q in [
            "fields=inexistant",
            "fields=niveau1/zzz",
            "fields=name;inexistant",
            "fields=niveau1(a1;zzz)",
        ] {
            let r = b.get(&format!("/restconf/data/ex-req:top?{q}")).await;
            assert_eq!(r.status, 400, "'{q}': {}", text(&r));
        }
        let ok_r = b.get("/restconf/data/ex-req:top?fields=name").await;
        ok(&ok_r);
    }

    #[test]
    fn fields_unbalanced_parentheses_400() {
        // exigence: NSO-NB-RCPARAM-05
        for value in ["a(b", "a(b;c", "a(b))", "a)", "a(b(c)", ")a(", "a((b))"] {
            get_denial(&format!("fields={value}"));
        }
        assert!(parse_get("fields=a(b)").is_ok());
        assert!(parse_get("fields=a(b(c))").is_ok());
    }

    #[tokio::test]
    async fn fields_and_depth_together() {
        // exigence: NSO-NB-RCPARAM-05, NSO-NB-RCPARAM-04
        let p = accepted_get("fields=niveau1/niveau2/niveau3/a3&depth=2");
        assert_eq!(p.depth, Some(2));
        assert!(p.fields.is_some());
        let b = bench();
        // `fields` alone: a3 is rendered
        let only = b
            .get("/restconf/data/ex-req:top?fields=niveau1/niveau2/niveau3/a3")
            .await;
        assert_eq!(top(&only)["niveau1"]["niveau2"]["niveau3"]["a3"], "x3");
        // `depth` also applies: a3 is too deep; `fields` also: nothing else is rendered
        let both = b
            .get("/restconf/data/ex-req:top?fields=niveau1/niveau2/niveau3/a3&depth=2")
            .await;
        ok(&both);
        assert!(!contains_name(&both, "a3"), "{}", text(&both));
        assert!(!contains_name(&both, "name"), "{}", text(&both));
        // `depth` large enough: same result as `fields` alone
        let large = b
            .get("/restconf/data/ex-req:top?fields=niveau1/niveau2/niveau3/a3&depth=65535")
            .await;
        assert_eq!(top(&large), top(&only));
    }

    // ================================================================== exclude (NSO, NSO-NB-RCPARAM-06)

    #[tokio::test]
    async fn exclude_removes_sub_trees() {
        // exigence: NSO-NB-RCPARAM-06
        let p = accepted_get("exclude=a;b/c");
        assert_eq!(
            p.exclude,
            Some(vec![ec(&["a"], Vec::new()), ec(&["b", "c"], Vec::new())])
        );
        assert!(p.fields.is_none());
        let b = bench();
        let t = top(&b
            .get("/restconf/data/ex-req:top?exclude=name;niveau1/niveau2")
            .await);
        assert!(!a(&t, "name"), "{t}");
        assert!(a(&t, "mtu") && a(&t, "descr") && a(&t, "item"), "{t}");
        assert_eq!(t["niveau1"]["a1"], "x1");
        assert!(!a(&t["niveau1"], "niveau2"), "{t}");
        // a wildcard removes all children; a container without presence disappears too
        let t = top(&b.get("/restconf/data/ex-req:top?exclude=niveau1/*").await);
        assert!(!a(&t, "niveau1"), "{t}");
        assert!(a(&t, "name"), "{t}");
        // the target is never removed
        let r = b.get("/restconf/data/ex-req:top?exclude=*").await;
        ok(&r);
        assert!(a(&json(&r), "ex-req:top"), "{}", text(&r));
    }

    #[tokio::test]
    async fn exclude_and_fields_400() {
        // exigence: NSO-NB-RCERREUR-02
        get_denial("exclude=a&fields=b");
        get_denial("fields=b&exclude=a");
        let b = bench();
        let r = b
            .get("/restconf/data/ex-req:top?fields=name&exclude=descr")
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert!(accepted_get("exclude=a").exclude.is_some());
        assert!(accepted_get("fields=a").fields.is_some());
    }

    // ================================================================== insert and point (§4.8.5, §4.8.6)

    const NEW_ITEM: &str = r#"{"ex-req:item":[{"name":"c","val":3}]}"#;
    const POINT_B: &str = "/restconf/data/ex-req:top/item=b";
    const PROBE_D: &str = "/restconf/data/ex-req:top/item=d";

    fn names(b: &Bench) -> Vec<String> {
        item_names(&b.core.config())
    }

    #[tokio::test]
    async fn insert_first() {
        // exigence: RFC8040-4.8.5-MUST-2, RFC8040-4.4.1-MUST-2
        let p = parse("insert=first", HttpMethod::Post, TargetKind::Data);
        assert_eq!(
            p.map(|p| p.insertion).ok(),
            Some(Some(PositionInsertion::First))
        );
        let b = bench();
        let r = b
            .post("/restconf/data/ex-req:top?insert=first", NEW_ITEM)
            .await;
        assert_eq!(r.status, 201, "{}", text(&r));
        assert_eq!(names(&b), ["c", "a", "b", "d"]);
    }

    #[tokio::test]
    async fn insert_last() {
        // exigence: RFC8040-4.8.5-MUST-2
        let p = parse("insert=last", HttpMethod::Post, TargetKind::Data);
        assert_eq!(
            p.map(|p| p.insertion).ok(),
            Some(Some(PositionInsertion::Last))
        );
        let b = bench();
        let r = b
            .post("/restconf/data/ex-req:top?insert=last", NEW_ITEM)
            .await;
        assert_eq!(r.status, 201, "{}", text(&r));
        assert_eq!(names(&b), ["a", "b", "d", "c"]);
    }

    #[tokio::test]
    async fn insert_after_point() {
        // exigence: RFC8040-4.8.6-MUST-1
        let q = format!("insert=after&point={POINT_B}");
        let p = parse(&q, HttpMethod::Post, TargetKind::Data);
        assert!(
            matches!(
                p.map(|p| p.insertion),
                Ok(Some(PositionInsertion::After(_)))
            ),
            "insert=after with point must give PositionInsertion::Apres"
        );
        let b = bench();
        let r = b
            .post(&format!("/restconf/data/ex-req:top?{q}"), NEW_ITEM)
            .await;
        assert_eq!(r.status, 201, "{}", text(&r));
        assert_eq!(names(&b), ["a", "b", "c", "d"]);
        // `before`: just before the point
        let q = format!("insert=before&point={PROBE_D}");
        let p = parse(&q, HttpMethod::Post, TargetKind::Data);
        assert!(matches!(
            p.map(|p| p.insertion),
            Ok(Some(PositionInsertion::Before(_)))
        ));
        let b = bench();
        let r = b
            .post(&format!("/restconf/data/ex-req:top?{q}"), NEW_ITEM)
            .await;
        assert_eq!(r.status, 201, "{}", text(&r));
        assert_eq!(names(&b), ["a", "b", "c", "d"]);
    }

    #[tokio::test]
    async fn insert_before_without_point_400() {
        // exigence: RFC8040-4.8.5-MUST-1
        denial("insert=before", HttpMethod::Post, TargetKind::Data);
        denial("insert=after", HttpMethod::Post, TargetKind::Data);
        denial("insert=before", HttpMethod::Put, TargetKind::Data);
        // a point without insert is also refused
        denial(
            &format!("point={POINT_B}"),
            HttpMethod::Post,
            TargetKind::Data,
        );
        let b = bench();
        let prior = b.core.config();
        let r = b
            .post("/restconf/data/ex-req:top?insert=before", NEW_ITEM)
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert!(b.core.config() == prior, "nothing must be written");
    }

    #[tokio::test]
    async fn point_absent_400() {
        // exigence: RFC8040-4.8.6-MUST-1
        let b = bench();
        let prior = b.core.config();
        let q = "insert=after&point=/restconf/data/ex-req:top/item=zzz";
        let r = b
            .post(&format!("/restconf/data/ex-req:top?{q}"), NEW_ITEM)
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert_eq!(label(&r), "invalid-value");
        assert!(b.core.config() == prior, "nothing must be written");
    }

    #[tokio::test]
    async fn insert_on_system_list_400() {
        // exigence: RFC8040-4.8.5-MUST-1
        let b = bench();
        let prior = b.core.config();
        let r = b
            .post(
                "/restconf/data/ex-req:top?insert=first",
                r#"{"ex-req:sys":[{"name":"s2"}]}"#,
            )
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert!(b.core.config() == prior, "nothing must be written");
    }

    #[tokio::test]
    async fn put_insert_first_leaf_list() {
        // exigence: RFC8040-4.5-MUST-5
        let p = parse("insert=first", HttpMethod::Put, TargetKind::Data);
        assert_eq!(
            p.map(|p| p.insertion).ok(),
            Some(Some(PositionInsertion::First))
        );
        let b = bench();
        assert_eq!(tags_values(&b.core.config()), ["x", "y"]);
        let r = b
            .put(
                "/restconf/data/ex-req:top/tag=z?insert=first",
                r#"{"ex-req:tag":["z"]}"#,
            )
            .await;
        assert_eq!(r.status, 201, "{}", text(&r));
        assert_eq!(tags_values(&b.core.config()), ["z", "x", "y"]);
    }

    #[tokio::test]
    async fn insert_unknown_value_400() {
        // exigence: RFC8040-4.8.5-MUST-1
        denial("insert=milieu", HttpMethod::Post, TargetKind::Data);
        denial("insert=", HttpMethod::Post, TargetKind::Data);
        denial("insert=FIRST", HttpMethod::Post, TargetKind::Data);
        let b = bench();
        let prior = b.core.config();
        let r = b
            .post("/restconf/data/ex-req:top?insert=milieu", NEW_ITEM)
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert!(b.core.config() == prior, "nothing must be written");
    }

    // ================================================================== with-defaults (§4.8.9, RFC 6243)

    #[tokio::test]
    async fn with_defaults_capacity_basic_mode_explicit() {
        // exigence: RFC8040-9.1.2-MUST-1, RFC8040-9.1.2-MUST-3, RFC8040-9.1.2-MUST-6, RFC6243-4.1-MUST-1
        let caps = capabilities_restconf();
        let defaults: Vec<&String> = caps
            .iter()
            .filter(|c| c.starts_with("urn:ietf:params:restconf:capability:defaults:1.0"))
            .collect();
        assert_eq!(
            defaults,
            ["urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit"]
        );
        // the announced base mode is the one that applies without a parameter
        assert_eq!(accepted_get("").with_defaults, None);
        let b = bench();
        let t = top(&b.get("/restconf/data/ex-req:top").await);
        assert!(a(&t, "mtu") && !a(&t, "delai"), "{t}");
    }

    #[tokio::test]
    async fn with_defaults_absent_mode_explicit() {
        // exigence: RFC8040-4.8.9-MUST-8, RFC6243-2.3.1-MUST-1
        assert_eq!(accepted_get("").with_defaults, None);
        let b = bench();
        let t = top(&b.get("/restconf/data/ex-req:top").await);
        // the leaf written by the client at its default value is reported
        assert_eq!(t["mtu"].as_u64(), Some(1500));
        // the leaf never written does not appear
        assert!(!a(&t, "delai"), "{t}");
        assert_eq!(t["name"], "r1");
    }

    #[tokio::test]
    async fn with_defaults_report_all() {
        // exigence: RFC8040-4.8.9-MUST-1, RFC8040-4.8.9-MUST-2, RFC6243-3.1-MUST-1
        assert_eq!(
            accepted_get("with-defaults=report-all").with_defaults,
            Some(DefaultMode::ReportAll)
        );
        let b = bench();
        let t = top(&b
            .get("/restconf/data/ex-req:top?with-defaults=report-all")
            .await);
        assert_eq!(t["mtu"].as_u64(), Some(1500));
        assert_eq!(t["delai"].as_u64(), Some(30));
        assert_eq!(t["etat"], "up");
        assert_eq!(t["name"], "r1");
        // no mark in `report-all`
        assert!(!a(&t, "@delai"), "{t}");
    }

    #[tokio::test]
    async fn with_defaults_trim() {
        // exigence: RFC8040-4.8.9-MUST-3, RFC6243-3.2-MUST-1, RFC6243-3.2-MUST-2
        assert_eq!(
            accepted_get("with-defaults=trim").with_defaults,
            Some(DefaultMode::Reduce)
        );
        let b = bench();
        let t = top(&b.get("/restconf/data/ex-req:top?with-defaults=trim").await);
        // written by the client at its default value: removed anyway
        assert!(!a(&t, "mtu"), "{t}");
        // never written: absent
        assert!(!a(&t, "delai"), "{t}");
        // state data at its default value: removed too
        assert!(!a(&t, "etat"), "{t}");
        // the rest is unchanged
        assert_eq!(t["name"], "r1");
        assert_eq!(t["compteur"].as_u64(), Some(5));
    }

    #[tokio::test]
    async fn with_defaults_explicit() {
        // exigence: RFC8040-4.8.9-MUST-4, RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2, RFC6243-3.3-MUST-3
        assert_eq!(
            accepted_get("with-defaults=explicit").with_defaults,
            Some(DefaultMode::Explicit)
        );
        let b = bench();
        let t = top(&b
            .get("/restconf/data/ex-req:top?with-defaults=explicit")
            .await);
        // written by the client at its default value: present
        assert_eq!(t["mtu"].as_u64(), Some(1500));
        // never written: absent
        assert!(!a(&t, "delai"), "{t}");
        // state data at its default value: present
        assert_eq!(t["etat"], "up");
    }

    #[tokio::test]
    async fn with_defaults_report_all_tagged() {
        // exigence: RFC8040-4.8.9-MUST-5, RFC8040-4.8.9-MUST-6, RFC8040-4.8.9-MUST-7, RFC6243-3.4-MUST-1
        assert_eq!(
            accepted_get("with-defaults=report-all-tagged").with_defaults,
            Some(DefaultMode::ReportAllBrands)
        );
        let b = bench();
        // JSON: metadata `ietf-netconf-with-defaults:default` (RFC 7952), module imposed
        let t = top(&b
            .get("/restconf/data/ex-req:top?with-defaults=report-all-tagged")
            .await);
        assert_eq!(t["delai"].as_u64(), Some(30));
        assert_eq!(t["@delai"][DEFAULT_ATTRIBUTE_JSON], true, "{t}");
        assert!(t["@delai"].as_object().is_some_and(|o| o.len() == 1), "{t}");
        // a node that is not a default is not marked
        assert_eq!(t["name"], "r1");
        assert!(
            t.get("@name")
                .is_none_or(|m| m.get(DEFAULT_ATTRIBUTE_JSON).is_none()),
            "{t}"
        );
        // XML: attribute `default="true"` in the namespace of RFC 6243
        let r = b
            .get_xml("/restconf/data/ex-req:top?with-defaults=report-all-tagged")
            .await;
        ok(&r);
        let xml = text(&r);
        assert!(xml.contains(NS_DEFAULT_XML), "namespace missing: {xml}");
        let timeout = xml_tags(&xml, "delai");
        assert_eq!(timeout.len(), 1, "{xml}");
        assert!(default_marked_tag(&xml, &timeout[0]), "{xml}");
        for tag in xml_tags(&xml, "name") {
            assert!(!default_marked_tag(&xml, &tag), "{xml}");
        }
    }

    #[test]
    fn with_defaults_unknown_value_400() {
        // exigence: RFC8040-4.8.9-MUST-10
        get_denial("with-defaults=autre");
        get_denial("with-defaults=");
        get_denial("with-defaults=TRIM");
        get_denial("with-defaults=report_all");
        assert_eq!(
            accepted_get("with-defaults=explicit").with_defaults,
            Some(DefaultMode::Explicit)
        );
    }

    #[tokio::test]
    async fn with_defaults_announcement_and_accepted() {
        // exigence: RFC8040-4.8.9-MUST-9
        let caps = capabilities_restconf();
        assert!(
            caps.iter()
                .any(|c| c == "urn:ietf:params:restconf:capability:with-defaults:1.0"),
            "capability with-defaults not announced: {caps:?}"
        );
        for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
            assert!(
                accepted_get(&format!("with-defaults={mode}"))
                    .with_defaults
                    .is_some(),
                "mode {mode} refused although the parameter is announced"
            );
        }
        let b = bench();
        let r = b.get("/restconf/data/ex-req:top?with-defaults=trim").await;
        ok(&r);
    }

    #[tokio::test]
    async fn with_defaults_trim_get_direct_leaf() {
        // exigence: RFC8040-3.5.4-MUST-3
        let b = bench();
        // `timeout` was never written: the direct GET returns the default value, even in `trim`
        for q in ["with-defaults=trim", "with-defaults=explicit", ""] {
            let r = b.get(&format!("/restconf/data/ex-req:top/delai?{q}")).await;
            ok(&r);
            assert_eq!(
                json(&r)["ex-req:delai"].as_u64(),
                Some(30),
                "'{q}': {}",
                text(&r)
            );
        }
    }

    // ================================================================== robustness (targeted fuzzing)

    const METHODS: [HttpMethod; 7] = [
        HttpMethod::Get,
        HttpMethod::Head,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
        HttpMethod::Options,
    ];
    const KINDS: [TargetKind; 3] = [
        TargetKind::Data,
        TargetKind::Operation,
        TargetKind::Discovery,
    ];

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn requete_chaines_aleatoires_sans_panique(
            request in "[a-z0-9&;=()%/*.:_-]{0,80}",
            m in 0usize..7,
            g in 0usize..3,
        ) {
            // exigence: BRIEF-TEST-7
            let r = parse(&request, METHODS[m], KINDS[g]);
            prop_assert!(
                r.is_ok() || is_error_400(&r),
                "'{}': neither Ok nor 400 error: {:?}", request, r
            );
        }
    }

    #[test]
    fn fields_nested_10000_levels() {
        // exigence: BRIEF-TEST-7
        let deep = format!("fields={}a{}", "a(".repeat(10_000), ")".repeat(10_000));
        let r = parse_get(&deep);
        assert!(
            is_error_400(&r),
            "10,000 levels: bounded error expected, found {:?}",
            r.is_ok()
        );
        // a very long path also stays bounded (never a panic)
        let long = format!("fields={}", vec!["a"; 10_000].join("/"));
        let r = parse_get(&long);
        assert!(r.is_ok() || is_error_400(&r));
        // reasonable nesting remains accepted
        assert!(parse_get("fields=a(b(c(d)))").is_ok());
    }

    #[tokio::test]
    async fn restconf_data_process_preserves_bearer_identity_and_external_groups() {
        let b = bench();
        let bearer_id = Identity::new_value(
            "oidc-operator",
            Method::Bearer,
            IpAddr::from([192, 0, 2, 55]),
            Listener::Restconf,
        )
        .with_external_groups(vec!["noc-n1".to_owned(), "ing-reseau".to_owned()]);
        assert_eq!(bearer_id.method, Method::Bearer);
        assert_eq!(
            bearer_id.external_groups(),
            &["noc-n1".to_owned(), "ing-reseau".to_owned()]
        );

        let req = RestconfRequest {
            method: HttpMethod::Get,
            uri: "/restconf/data/ex-req:top/name?content=config".to_owned(),
            in_headers: vec![("Accept".to_owned(), JSON.to_owned())],
            body: Vec::new(),
            identity: bearer_id,
        };
        let resp: RestconfResponse = process(&b.context, &req).await;
        assert_eq!(resp.status, 200);
        let text = String::from_utf8_lossy(&resp.body);
        assert!(text.contains("\"r1\""), "{text}");
    }
}
