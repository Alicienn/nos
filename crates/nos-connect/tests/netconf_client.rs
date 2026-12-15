//! Locked acceptance tests (WP119T): the NETCONF client of `nos-connect`
//! (`<hello>`, `message-id`, operations of section 7 of RFC 6241, `candidate`, `validate`,
//! `<rpc-error>`, timeouts).
//!
//! Written against the signatures of contract `contrats/nos-connect/connect.md` (§4, §4.1, §4.2, §5)
//! and against the simulator `nos-testkit` (`contrats/nos-testkit/testkit.md`), without reading the client
//! code. The simulator is reached over SSH (`NetconfConnector`) on `127.0.0.1`; its log
//! serves as an independent oracle for what the client actually sends.
//!
//! The simulator cannot do everything (no `validate`, no misconfigured `<hello>`, no
//! `error-path`, no reply to the wrong `message-id`, `Silent` failures not yet implemented).
//! In these cases only, the test talks to a minimal **scripted peer** (`PairScripted`) placed on an
//! in-memory stream: it sends exactly the bytes described in the test, at end of message
//! (`]]>]]>`, `base:1.0`), and records what it receives. This is not a second simulator.
//!
//! Reading choices of the contract by these tests:
//! - an error returned by `ClientNetconf` is `Operation { .. }`; its nature is tested by
//!   `cause()` (contract §5);
//! - the client returns bytes, never a tree: the returned fragment is compared as XML with the content
//!   of the simulator (the oracle `NodeXml` of `nos-testkit`), not decoded by `nos-data`;
//! - the exact name of the capability in `AbsentCapability` is not fixed: we require that it cite the
//!   capability (`candidate`, `validate`, `rollback-on-error`, `ietf-netconf-monitoring`);
//! - the chosen base version has no accessor: it is observed on the bytes that the
//!   simulator logs (end of message or chunks).
//
// exigence-na: RFC6241-7.3-MUST-1 server rule (it returns invalid-value); the client only adds a local refusal, covered by copy_config_meme_source_cible

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_connect::errors::{ConnectionError, RpcError, RpcErrorType, RpcLabel, RpcSeverity};
    use nos_connect::netconf_client::{
        CAP_BASE_1_0, CAP_CANDIDATE, CAP_ROLLBACK_ON_ERROR, CAP_VALIDATE, CAP_WRITABLE_RUNNING,
        ClientNetconf, Connector, ErrorOption, Filter, NETCONF_SPACE, NetconfConnector,
        OptionsEdition,
    };
    use nos_connect::netconf_transport::{
        Authentication, HostVerification, Secret, SshTarget, TransportNetconf, TransportTimeouts,
    };
    use nos_data::merge::DefaultOperation;
    use nos_data::tree::IdDatastore;
    use nos_testkit::sim_netconf::{
        Authentication as AuthentificationSim, ConfigSimulator, Direction, LogMessage, Simulator,
        SimulatorHandle, VersionBase,
    };
    use nos_testkit::sim_store::{Datastore, LightPath, LightSchema, ListDefinition, NodeXml};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::task::JoinHandle;

    const NS_NC: &str = NETCONF_SPACE;
    const NS_CONF: &str = "urn:example:conf";
    const END: &[u8] = b"]]>]]>";

    /// Initial simulator configuration: `conf` (two interfaces), `other` and `state`.
    const INITIAL_CONFIG: &str = concat!(
        "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
        "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom>",
        "<interface><name>eth0</name><mtu>1500</mtu></interface>",
        "<interface><name>eth1</name><mtu>9000</mtu></interface></conf>",
        "<autre xmlns=\"urn:example:conf\"><x>outside-filter</x></autre>",
        "<etat xmlns=\"urn:example:conf\"><uptime>42</uptime></etat>",
        "</data>"
    );

    const CONF_FILTER: &str = "<conf xmlns=\"urn:example:conf\"/>";

    // ------------------------------------------------------------------ helpers: credentials

    fn random() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    // ------------------------------------------------------------------ helpers: simulator

    struct Bench {
        sim: SimulatorHandle,
        user: String,
        password: String,
    }

    fn schema_conf() -> LightSchema {
        let ns = Some(NS_CONF.to_owned());
        LightSchema {
            lists: vec![ListDefinition {
                path: LightPath {
                    segments: vec![
                        (ns.clone(), "conf".to_owned()),
                        (ns, "interface".to_owned()),
                    ],
                },
                keys: vec!["name".to_owned()],
            }],
            leaf_lists: Vec::new(),
        }
    }

    impl Bench {
        async fn start(setting: impl FnOnce(&mut ConfigSimulator)) -> Bench {
            let user = format!("u{}", random());
            let password = format!("p{}{}", random(), random());
            let mut config = ConfigSimulator::new_value(
                "sim-wp119",
                AuthentificationSim::Password {
                    user: user.clone(),
                    password: password.clone(),
                },
            );
            let initial = NodeXml::parse(INITIAL_CONFIG).expect("initial config");
            config.config_initial = Some(Arc::new(initial));
            config.schema = schema_conf();
            setting(&mut config);
            let sim = Simulator::start(config).await.expect("simulator");
            Bench {
                sim,
                user,
                password,
            }
        }

        fn target(&self) -> SshTarget {
            let address = self.sim.address();
            let mut target = SshTarget::new_value(
                "127.0.0.1",
                &self.user,
                Authentication::Password(Secret::new(self.password.clone())),
                HostVerification::Fingerprint(self.sim.fingerprint_host_key()),
            );
            target.port = address.port();
            target
        }

        async fn open(&self) -> ClientNetconf {
            self.open_with(connector()).await
        }

        async fn open_with(&self, connector: NetconfConnector) -> ClientNetconf {
            match connector.open(&self.target(), None).await {
                Ok(client) => client,
                Err(e) => panic!("cannot open session: {e}"),
            }
        }
    }

    fn connector() -> NetconfConnector {
        NetconfConnector::new().with_timeouts(TransportTimeouts {
            connection: Duration::from_secs(10),
            response: Duration::from_secs(10),
        })
    }

    fn error<T>(outcome: Result<T, ConnectionError>) -> ConnectionError {
        match outcome {
            Err(e) => e,
            Ok(_) => panic!("an error was expected"),
        }
    }

    fn rpc_errors(e: &ConnectionError) -> Vec<RpcError> {
        match e.cause() {
            ConnectionError::Rpc { errors, .. } => errors.clone(),
            _ => Vec::new(),
        }
    }

    fn filter_conf() -> Filter {
        Filter::Subtree(CONF_FILTER.as_bytes().to_vec())
    }

    fn load_name(name: &str) -> Vec<u8> {
        format!("<conf xmlns=\"urn:example:conf\"><nom>{name}</nom></conf>").into_bytes()
    }

    /// Requests `<rpc>` received by the simulator, in order.
    fn rpcs_received(sim: &SimulatorHandle) -> Vec<(LogMessage, NodeXml)> {
        sim.log()
            .into_iter()
            .filter(|m| m.direction == Direction::Received)
            .filter_map(|m| NodeXml::parse(&m.xml).ok().map(|n| (m, n)))
            .filter(|(_, n)| n.name == "rpc")
            .collect()
    }

    fn id_message(rpc: &NodeXml) -> u64 {
        rpc.attributes
            .iter()
            .find(|a| a.name == "message-id")
            .and_then(|a| a.value.parse().ok())
            .expect("integer message-id")
    }

    fn received_operations(sim: &SimulatorHandle) -> Vec<String> {
        rpcs_received(sim)
            .into_iter()
            .map(|(_, n)| {
                n.children
                    .first()
                    .map(|e| e.name.clone())
                    .unwrap_or_default()
            })
            .collect()
    }

    /// Fragment returned by the client, placed under a `<data>` to analyze it with the oracle.
    fn fragment(bytes: &[u8]) -> Vec<NodeXml> {
        let text = std::str::from_utf8(bytes).expect("fragment UTF-8");
        let document = format!("<data xmlns=\"{NS_NC}\">{text}</data>");
        NodeXml::parse(&document)
            .expect("well-formed fragment XML")
            .children
    }

    fn canonical(node: &NodeXml) -> NodeXml {
        let mut copy = node.clone();
        copy.children = node.children.iter().map(canonical).collect();
        copy.children.sort_by_key(NodeXml::serialize);
        copy
    }

    fn canonical_list(nodes: &[NodeXml]) -> Vec<NodeXml> {
        let mut list: Vec<NodeXml> = nodes.iter().map(canonical).collect();
        list.sort_by_key(NodeXml::serialize);
        list
    }

    fn xml(text: &str) -> NodeXml {
        NodeXml::parse(text).expect("well-formed test XML")
    }

    fn config_of(sim: &SimulatorHandle, ds: Datastore) -> Vec<NodeXml> {
        canonical_list(&sim.config(ds).children)
    }

    async fn wait_sessions(sim: &SimulatorHandle, expected: usize) -> usize {
        for _ in 0..60 {
            if sim.sessions_open() == expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        sim.sessions_open()
    }

    // ------------------------------------------------------------------ helpers: scripted peer

    #[derive(Default)]
    struct Observations {
        messages: Mutex<Vec<String>>,
        hello_before_send: AtomicBool,
        flow_closed: AtomicBool,
    }

    enum Rule {
        /// Content of the `<rpc-reply>`.
        Body(String),
        /// Content of the `<rpc-reply>` and `message-id` to put in place of the one in the request.
        OtherId(String, String),
        /// Content of a `<rpc-reply>` without any `message-id` attribute.
        WithoutId(String),
        /// No reply.
        Silent,
    }

    struct Script {
        hello: String,
        rules: Vec<(&'static str, Rule)>,
        /// `Some(d)`: reads the client's `<hello>`, waits for `d`, then sends its own.
        hello_delay: Option<Duration>,
    }

    struct PairScripted {
        client: Option<DuplexStream>,
        observation: Arc<Observations>,
        task: JoinHandle<()>,
    }

    fn hello_pair(capabilities: &[&str], session_id: Option<&str>) -> String {
        let caps: String = capabilities
            .iter()
            .map(|c| format!("<capability>{c}</capability>"))
            .collect();
        let session = session_id
            .map(|s| format!("<session-id>{s}</session-id>"))
            .unwrap_or_default();
        format!("<hello xmlns=\"{NS_NC}\"><capabilities>{caps}</capabilities>{session}</hello>")
    }

    enum Read {
        Message(String),
        End,
        Timeout,
    }

    async fn read_message(
        flow: &mut DuplexStream,
        buffer: &mut Vec<u8>,
        timeout: Duration,
    ) -> Read {
        loop {
            if let Some(position) = buffer.windows(END.len()).position(|w| w == END) {
                let message = String::from_utf8_lossy(&buffer[..position]).into_owned();
                buffer.drain(..position + END.len());
                return Read::Message(message);
            }
            let mut block = [0_u8; 4096];
            match tokio::time::timeout(timeout, flow.read(&mut block)).await {
                Err(_) => return Read::Timeout,
                Ok(Err(_) | Ok(0)) => return Read::End,
                Ok(Ok(n)) => buffer.extend_from_slice(&block[..n]),
            }
        }
    }

    fn id_of(message: &str) -> Option<String> {
        let start = message.find("message-id=\"")? + "message-id=\"".len();
        let length = message[start..].find('"')?;
        Some(message[start..start + length].to_owned())
    }

    async fn write(flow: &mut DuplexStream, message: &str) -> bool {
        let mut bytes = message.as_bytes().to_vec();
        bytes.extend_from_slice(END);
        flow.write_all(&bytes).await.is_ok() && flow.flush().await.is_ok()
    }

    async fn play(mut flow: DuplexStream, script: Script, observation: Arc<Observations>) {
        let mut buffer = Vec::new();
        let record = |m: String| {
            if let Ok(mut v) = observation.messages.lock() {
                v.push(m);
            }
        };
        if let Some(delay) = script.hello_delay {
            match read_message(&mut flow, &mut buffer, Duration::from_secs(3)).await {
                Read::Message(m) => {
                    record(m);
                    observation.hello_before_send.store(true, Ordering::SeqCst);
                }
                Read::End => {
                    observation.flow_closed.store(true, Ordering::SeqCst);
                    return;
                }
                Read::Timeout => {}
            }
            tokio::time::sleep(delay).await;
        }
        if !write(&mut flow, &script.hello).await {
            return;
        }
        loop {
            match read_message(&mut flow, &mut buffer, Duration::from_secs(10)).await {
                Read::Message(m) => {
                    record(m.clone());
                    if !m.contains("<rpc") {
                        continue;
                    }
                    let id = id_of(&m).unwrap_or_default();
                    if m.contains("<close-session") {
                        let response = format!(
                            "<rpc-reply xmlns=\"{NS_NC}\" message-id=\"{id}\"><ok/></rpc-reply>"
                        );
                        write(&mut flow, &response).await;
                        return;
                    }
                    let rule = script
                        .rules
                        .iter()
                        .find(|(pattern, _)| m.contains(pattern))
                        .map(|(_, r)| r);
                    let (body, id_reponse) = match rule {
                        Some(Rule::Silent) => continue,
                        Some(Rule::WithoutId(c)) => {
                            let response = format!("<rpc-reply xmlns=\"{NS_NC}\">{c}</rpc-reply>");
                            if !write(&mut flow, &response).await {
                                return;
                            }
                            continue;
                        }
                        Some(Rule::Body(c)) => (c.clone(), id),
                        Some(Rule::OtherId(c, other)) => (c.clone(), other.clone()),
                        None => ("<ok/>".to_owned(), id),
                    };
                    let response = format!(
                        "<rpc-reply xmlns=\"{NS_NC}\" message-id=\"{id_reponse}\">{body}</rpc-reply>"
                    );
                    if !write(&mut flow, &response).await {
                        return;
                    }
                }
                Read::End => {
                    observation.flow_closed.store(true, Ordering::SeqCst);
                    return;
                }
                Read::Timeout => return,
            }
        }
    }

    impl PairScripted {
        fn launch(script: Script) -> PairScripted {
            let (client, server) = tokio::io::duplex(1 << 20);
            let observation = Arc::new(Observations::default());
            let task = tokio::spawn(play(server, script, Arc::clone(&observation)));
            PairScripted {
                client: Some(client),
                observation,
                task,
            }
        }

        async fn open(
            &mut self,
            response: Duration,
            capabilities_client: &[String],
        ) -> Result<ClientNetconf, ConnectionError> {
            let flow = self.client.take().expect("flow already taken");
            let timeouts = TransportTimeouts {
                connection: Duration::from_secs(5),
                response,
            };
            let transport = TransportNetconf::on_flow(flow, timeouts).with_name("pair-test");
            ClientNetconf::open(transport, capabilities_client).await
        }

        /// Waits for the peer to end (the client must have been abandoned) and returns what it saw.
        async fn terminate(self) -> Arc<Observations> {
            let PairScripted {
                observation, task, ..
            } = self;
            let _ = tokio::time::timeout(Duration::from_secs(15), task).await;
            observation
        }
    }

    /// Closes the client side (the function takes the session and releases it).
    fn abandon(_client: ClientNetconf) {}

    fn seen_messages(observation: &Observations) -> Vec<String> {
        observation
            .messages
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    fn caps_1_0() -> Vec<String> {
        vec![CAP_BASE_1_0.to_owned()]
    }

    fn pair_standard(capabilities: &[&str], rules: Vec<(&'static str, Rule)>) -> PairScripted {
        PairScripted::launch(Script {
            hello: hello_pair(capabilities, Some("7")),
            rules,
            hello_delay: None,
        })
    }

    // ================================================================== hello

    // exigence: RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-6
    #[tokio::test]
    async fn hello_capabilities_read() {
        let module = "urn:example:conf?module=ex-conf&revision=2024-01-10";
        let bench = Bench::start(|c| {
            c.capabilities_additional = vec![CAP_VALIDATE.to_owned(), module.to_owned()];
        })
        .await;
        let client = bench.open().await;
        let capabilities = client.capabilities();
        assert!(capabilities.base_1_0 && capabilities.base_1_1);
        assert!(capabilities.candidate && capabilities.writable_running);
        assert!(capabilities.validate);
        assert!(!capabilities.confirmed_commit && !capabilities.startup);
        assert_eq!(capabilities.announced_modules, vec![module.to_owned()]);
        assert!(capabilities.all_of_them.contains(&module.to_owned()));
        let hello_server = bench
            .sim
            .log()
            .into_iter()
            .find(|m| m.direction == Direction::Sent)
            .expect("server hello in the log");
        assert!(client.id_session() > 0);
        assert_eq!(client.id_session(), hello_server.session_id);
    }

    // exigence: RFC6241-8.1-MUST-7
    #[tokio::test]
    async fn hello_client_without_session_id() {
        let bench = Bench::start(|_| {}).await;
        let _client = bench.open().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let first = loop {
            if let Some(msg) = bench
                .sim
                .log()
                .into_iter()
                .find(|m| m.direction == Direction::Received)
            {
                break msg;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "client hello in the log"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let hello = xml(&first.xml);
        assert_eq!(hello.name, "hello");
        assert!(hello.child(Some(NS_NC), "session-id").is_none());
        let announcements: Vec<String> = hello
            .child(Some(NS_NC), "capabilities")
            .map(|c| c.children.iter().filter_map(|e| e.text.clone()).collect())
            .unwrap_or_default();
        assert!(announcements.contains(&CAP_BASE_1_0.to_owned()));
        assert!(announcements.contains(&"urn:ietf:params:netconf:base:1.1".to_owned()));
    }

    // exigence: RFC6241-8.1-MUST-10
    #[tokio::test]
    async fn hello_client_sent_without_wait() {
        let mut pair = PairScripted::launch(Script {
            hello: hello_pair(&[CAP_BASE_1_0], Some("3")),
            rules: Vec::new(),
            hello_delay: Some(Duration::from_secs(1)),
        });
        let client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session opened despite the peer's delayed <hello>");
        assert_eq!(client.id_session(), 3);
        abandon(client);
        let observation = pair.terminate().await;
        assert!(
            observation.hello_before_send.load(Ordering::SeqCst),
            "the client <hello> must be sent before the peer's"
        );
    }

    // exigence: RFC6241-8.1-MUST-9
    #[tokio::test]
    async fn hello_server_without_session_id_refused() {
        let mut pair = PairScripted::launch(Script {
            hello: hello_pair(&[CAP_BASE_1_0], None),
            rules: Vec::new(),
            hello_delay: None,
        });
        let e = error(pair.open(Duration::from_secs(5), &caps_1_0()).await);
        assert!(
            matches!(e.cause(), ConnectionError::InvalidHello { .. }),
            "{e}"
        );
        let observation = pair.terminate().await;
        assert!(
            observation.flow_closed.load(Ordering::SeqCst),
            "flow not closed"
        );
        let seen_items = seen_messages(&observation);
        assert!(
            seen_items.iter().all(|m| !m.contains("close-session")),
            "{seen_items:?}"
        );
    }

    // exigence: RFC6241-8.1-MUST-4
    #[tokio::test]
    async fn hello_no_common_version_refused() {
        let mut pair = PairScripted::launch(Script {
            hello: hello_pair(&["urn:ietf:params:netconf:base:2.0"], Some("5")),
            rules: Vec::new(),
            hello_delay: None,
        });
        let e = error(pair.open(Duration::from_secs(5), &caps_1_0()).await);
        assert!(matches!(e.cause(), ConnectionError::NoCommonVersion), "{e}");
        let observation = pair.terminate().await;
        let seen_items = seen_messages(&observation);
        assert!(
            seen_items.iter().all(|m| !m.contains("<rpc")),
            "{seen_items:?}"
        );
    }

    // exigence: RFC6241-8.1-MUST-5
    #[tokio::test]
    async fn hello_highest_version() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        assert!(client.capabilities().base_1_0 && client.capabilities().base_1_1);
        client
            .get_config(IdDatastore::Running, Some(&filter_conf()))
            .await
            .expect("get-config");
        let log = bench.sim.log();
        let hellos: Vec<&LogMessage> = log
            .iter()
            .filter(|m| m.direction == Direction::Received && m.xml.contains("<hello"))
            .collect();
        assert_eq!(hellos.len(), 1);
        assert!(
            hellos[0].bytes.ends_with(END),
            "the <hello> stays end of message"
        );
        let requests = rpcs_received(&bench.sim);
        assert_eq!(requests.len(), 1);
        let bytes = &requests[0].0.bytes;
        assert!(bytes.starts_with(b"\n#"), "1.1 chosen: chunks expected");
        assert!(bytes.ends_with(b"\n##\n"));
    }

    // exigence: RFC6241-8.1-MUST-5
    #[tokio::test]
    async fn hello_common_version_only_1_0() {
        let bench = Bench::start(|c| c.versions_base = vec![VersionBase::V1_0]).await;
        let mut client = bench.open().await;
        assert!(client.capabilities().base_1_0 && !client.capabilities().base_1_1);
        client
            .get_config(IdDatastore::Running, Some(&filter_conf()))
            .await
            .expect("get-config");
        let requests = rpcs_received(&bench.sim);
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].0.bytes.ends_with(END),
            "end of message expected"
        );
        assert!(!requests[0].0.bytes.starts_with(b"\n#"));
    }

    // exigence: RFC6241-8-MUST-1
    #[tokio::test]
    async fn hello_unknown_capability_ignored() {
        let unknown_entry = "urn:example:inconnue:1.0";
        let bench =
            Bench::start(|c| c.capabilities_additional = vec![unknown_entry.to_owned()]).await;
        let mut client = bench.open().await;
        assert!(
            client
                .capabilities()
                .all_of_them
                .contains(&unknown_entry.to_owned())
        );
        assert!(client.capabilities().candidate);
        let reading = client
            .get_config(IdDatastore::Running, Some(&filter_conf()))
            .await;
        assert!(reading.is_ok(), "the session must remain usable");
    }

    // ================================================================== message-id

    // exigence: RFC6241-4.1-MUST-1
    #[tokio::test]
    async fn rpc_message_id_unique_increasing() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        for _ in 0..5 {
            client
                .get_config(IdDatastore::Running, Some(&filter_conf()))
                .await
                .expect("get-config");
        }
        let ids: Vec<u64> = rpcs_received(&bench.sim)
            .iter()
            .map(|(_, n)| id_message(n))
            .collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5]);
    }

    // exigence: RFC6241-4.1-MUST-2
    #[tokio::test]
    async fn rpc_response_message_id_different_refused() {
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![(
                "<get-config",
                Rule::OtherId("<data/>".to_owned(), "99".to_owned()),
            )],
        );
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = error(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(
                e.cause(),
                ConnectionError::UnexpectedResponse { expected, received: Some(received), .. }
                    if expected == "1" && received == "99"
            ),
            "{e}"
        );
        assert!(!client.is_usable());
        let sequence = error(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(sequence.cause(), ConnectionError::ClosedSession),
            "{sequence}"
        );
        abandon(client);
        let observation = pair.terminate().await;
        let requests = seen_messages(&observation)
            .into_iter()
            .filter(|m| m.contains("<rpc"))
            .count();
        assert_eq!(requests, 1, "the unusable session sends nothing more");
    }

    // exigence: RFC6241-4.5-MUST-2
    #[tokio::test]
    async fn rpc_responses_in_order() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let first = Filter::Subtree(CONF_FILTER.as_bytes().to_vec());
        let second = Filter::Subtree(b"<autre xmlns=\"urn:example:conf\"/>".to_vec());
        let a = client
            .get_config(IdDatastore::Running, Some(&first))
            .await
            .expect("first get-config");
        let b = client
            .get_config(IdDatastore::Running, Some(&second))
            .await
            .expect("second get-config");
        assert!(String::from_utf8_lossy(&a).contains("pe-test"));
        assert!(String::from_utf8_lossy(&b).contains("outside-filter"));
        let log = bench.sim.log();
        let ids_received: Vec<u64> = rpcs_received(&bench.sim)
            .iter()
            .map(|(_, n)| id_message(n))
            .collect();
        let ids_sent: Vec<u64> = log
            .iter()
            .filter(|m| m.direction == Direction::Sent)
            .filter_map(|m| NodeXml::parse(&m.xml).ok())
            .filter(|n| n.name == "rpc-reply")
            .map(|n| id_message(&n))
            .collect();
        assert_eq!(ids_received, ids_sent);
        assert_eq!(ids_received.len(), 2);
        assert!(ids_received[0] < ids_received[1]);
    }

    // ================================================================== get-config, get

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[tokio::test]
    async fn get_config_running_filtered() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let bytes = client
            .get_config(IdDatastore::Running, Some(&filter_conf()))
            .await
            .expect("get-config");
        let received = canonical_list(&fragment(&bytes));
        assert_eq!(received.len(), 1, "only the requested subtree is returned");
        let expected = canonical_list(&[xml(concat!(
            "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom>",
            "<interface><name>eth0</name><mtu>1500</mtu></interface>",
            "<interface><name>eth1</name><mtu>9000</mtu></interface></conf>"
        ))]);
        assert_eq!(received, expected);
        let requests = rpcs_received(&bench.sim);
        let get_config = requests[0].1.children.first().expect("get-config received");
        assert_eq!(get_config.name, "get-config");
        let filter = get_config.child(Some(NS_NC), "filter").expect("filter");
        assert!(
            filter
                .attributes
                .iter()
                .any(|a| a.name == "type" && a.value == "subtree")
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn get_config_candidate() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        client
            .edit_config(
                IdDatastore::Candidate,
                &load_name("pe-candidate"),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
        let candidate = client
            .get_config(IdDatastore::Candidate, Some(&filter_conf()))
            .await
            .expect("get-config candidate");
        let running = client
            .get_config(IdDatastore::Running, Some(&filter_conf()))
            .await
            .expect("get-config running");
        let candidate = String::from_utf8_lossy(&candidate).into_owned();
        let running = String::from_utf8_lossy(&running).into_owned();
        assert!(candidate.contains("pe-candidate"), "{candidate}");
        assert!(!running.contains("pe-candidate"), "{running}");
        assert!(running.contains("pe-test"), "{running}");
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn get_config_capability_absent() {
        let bench = Bench::start(|c| c.with_candidate = false).await;
        let mut client = bench.open().await;
        assert!(!client.capabilities().candidate);
        let e = error(client.get_config(IdDatastore::Candidate, None).await);
        assert!(
            matches!(
                e.cause(),
                ConnectionError::AbsentCapability { capability } if capability.contains("candidate")
            ),
            "{e}"
        );
        assert!(rpcs_received(&bench.sim).is_empty(), "nothing must be sent");
        client
            .get_config(IdDatastore::Running, Some(&filter_conf()))
            .await
            .expect("get-config running");
        let ids: Vec<u64> = rpcs_received(&bench.sim)
            .iter()
            .map(|(_, n)| id_message(n))
            .collect();
        assert_eq!(
            ids,
            vec![1],
            "the local refusal does not consume a message-id"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn get_data_state() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let filter = Filter::Subtree(b"<etat xmlns=\"urn:example:conf\"/>".to_vec());
        let bytes = client.get(Some(&filter)).await.expect("get");
        let received = canonical_list(&fragment(&bytes));
        let expected = canonical_list(&[xml(
            "<etat xmlns=\"urn:example:conf\"><uptime>42</uptime></etat>",
        )]);
        assert_eq!(received, expected);
        assert_eq!(received_operations(&bench.sim), vec!["get".to_owned()]);
    }

    // ================================================================== edit-config

    // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_merge() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let load = concat!(
            "<conf xmlns=\"urn:example:conf\"><nom>pe-fusionne</nom>",
            "<interface><name>eth0</name><description>lien-amont</description></interface>",
            "<interface><name>eth2</name><mtu>1280</mtu></interface></conf>"
        );
        let options = OptionsEdition {
            default_operation: Some(DefaultOperation::Merge),
            ..OptionsEdition::default()
        };
        client
            .edit_config(IdDatastore::Running, load.as_bytes(), &options)
            .await
            .expect("edit-config merge");
        let expected = canonical_list(&xml(concat!(
            "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
            "<conf xmlns=\"urn:example:conf\"><nom>pe-fusionne</nom>",
            "<interface><name>eth0</name><mtu>1500</mtu><description>lien-amont</description></interface>",
            "<interface><name>eth1</name><mtu>9000</mtu></interface>",
            "<interface><name>eth2</name><mtu>1280</mtu></interface></conf>",
            "<autre xmlns=\"urn:example:conf\"><x>outside-filter</x></autre>",
            "<etat xmlns=\"urn:example:conf\"><uptime>42</uptime></etat></data>"
        ))
        .children);
        assert_eq!(config_of(&bench.sim, Datastore::Running), expected);
        let requests = rpcs_received(&bench.sim);
        assert!(
            requests[0].0.xml.contains(load),
            "config copied byte for byte"
        );
        let edition = requests[0].1.children.first().expect("edit-config");
        assert_eq!(edition.name, "edit-config");
        let default_value = edition
            .child(Some(NS_NC), "default-operation")
            .and_then(|n| n.text.clone());
        assert_eq!(default_value.as_deref(), Some("merge"));
    }

    // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_operations_by_node() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let load = concat!(
            "<conf xmlns=\"urn:example:conf\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
            "<interface nc:operation=\"create\"><name>eth9</name><mtu>1280</mtu></interface>",
            "<interface nc:operation=\"replace\"><name>eth0</name><mtu>1400</mtu></interface>",
            "<interface nc:operation=\"delete\"><name>eth1</name></interface>",
            "<interface nc:operation=\"remove\"><name>absent</name></interface></conf>"
        );
        client
            .edit_config(
                IdDatastore::Running,
                load.as_bytes(),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config with operations");
        let requests = rpcs_received(&bench.sim);
        assert!(
            requests[0].0.xml.contains(load),
            "config copied byte for byte"
        );
        let conf = requests[0].1.children[0]
            .child(Some(NS_NC), "config")
            .and_then(|c| c.child(Some(NS_CONF), "conf"))
            .expect("<config><conf/>");
        let operations: Vec<(Option<String>, String)> = conf
            .named_children(Some(NS_CONF), "interface")
            .iter()
            .flat_map(|i| i.attributes.iter())
            .filter(|a| a.name == "operation")
            .map(|a| (a.namespace_names.clone(), a.value.clone()))
            .collect();
        let expected_values: Vec<(Option<String>, String)> =
            ["create", "replace", "delete", "remove"]
                .iter()
                .map(|o| (Some(NS_NC.to_owned()), (*o).to_owned()))
                .collect();
        assert_eq!(operations, expected_values);
        let expected = canonical_list(
            &xml(concat!(
                "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
                "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom>",
                "<interface><name>eth0</name><mtu>1400</mtu></interface>",
                "<interface><name>eth9</name><mtu>1280</mtu></interface></conf>",
                "<autre xmlns=\"urn:example:conf\"><x>outside-filter</x></autre>",
                "<etat xmlns=\"urn:example:conf\"><uptime>42</uptime></etat></data>"
            ))
            .children,
        );
        assert_eq!(config_of(&bench.sim, Datastore::Running), expected);
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn edit_config_target_per_capabilities() {
        let bench = Bench::start(|c| c.with_candidate = false).await;
        let mut client = bench.open().await;
        assert!(client.capabilities().writable_running && !client.capabilities().candidate);
        let on_running = client
            .edit_config(
                IdDatastore::Running,
                &load_name("pe-running"),
                &OptionsEdition::default(),
            )
            .await;
        assert!(
            on_running.is_ok(),
            "running is accepted with :writable-running"
        );
        let sent_all = rpcs_received(&bench.sim).len();
        assert_eq!(sent_all, 1);
        let e = error(
            client
                .edit_config(
                    IdDatastore::Candidate,
                    &load_name("pe-candidate"),
                    &OptionsEdition::default(),
                )
                .await,
        );
        assert!(
            matches!(
                e.cause(),
                ConnectionError::AbsentCapability { capability } if capability.contains("candidate")
            ),
            "{e}"
        );
        assert_eq!(
            rpcs_received(&bench.sim).len(),
            sent_all,
            "local refusal: nothing sent"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn edit_config_rollback_on_error() {
        let options = OptionsEdition {
            error: Some(ErrorOption::RollbackOnError),
            ..OptionsEdition::default()
        };
        let with = Bench::start(|c| {
            c.capabilities_additional = vec![CAP_ROLLBACK_ON_ERROR.to_owned()];
        })
        .await;
        let mut client = with.open().await;
        assert!(client.capabilities().rollback_on_error);
        let accepted = client
            .edit_config(IdDatastore::Running, &load_name("pe-rollback"), &options)
            .await;
        assert!(accepted.is_ok(), "announced: must be sent");
        let requests = rpcs_received(&with.sim);
        let edition = requests[0].1.children.first().expect("edit-config");
        let option = edition
            .child(Some(NS_NC), "error-option")
            .and_then(|n| n.text.clone());
        assert_eq!(option.as_deref(), Some("rollback-on-error"));

        let without = Bench::start(|_| {}).await;
        let mut client = without.open().await;
        assert!(!client.capabilities().rollback_on_error);
        let e = error(
            client
                .edit_config(IdDatastore::Running, &load_name("pe-rollback"), &options)
                .await,
        );
        assert!(
            matches!(
                e.cause(),
                ConnectionError::AbsentCapability { capability } if capability.contains("rollback-on-error")
            ),
            "{e}"
        );
        assert!(
            rpcs_received(&without.sim).is_empty(),
            "local refusal: nothing sent"
        );
    }

    // ================================================================== rpc-error

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn edit_config_rpc_error_detailed() {
        let xml_error = concat!(
            "<rpc-error xmlns:ex=\"urn:example:conf\">",
            "<error-type>application</error-type>",
            "<error-tag>invalid-value</error-tag>",
            "<error-severity>error</error-severity>",
            "<error-app-tag>mtu-out-of-range</error-app-tag>",
            "<error-path>/ex:conf/ex:interface[ex:name='eth0']/ex:mtu</error-path>",
            "<error-message>mtu out of range</error-message>",
            "<error-info><bad-element>mtu</bad-element></error-info></rpc-error>"
        );
        let mut pair = pair_standard(
            &[CAP_BASE_1_0, CAP_WRITABLE_RUNNING],
            vec![("<edit-config", Rule::Body(xml_error.to_owned()))],
        );
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = error(
            client
                .edit_config(
                    IdDatastore::Running,
                    &load_name("pe-error"),
                    &OptionsEdition::default(),
                )
                .await,
        );
        let errors = rpc_errors(&e);
        assert_eq!(errors.len(), 1, "{e}");
        let rpc = &errors[0];
        assert_eq!(rpc.error_type, RpcErrorType::Application);
        assert_eq!(rpc.label, RpcLabel::InvalidValue);
        assert_eq!(rpc.severity, RpcSeverity::Error);
        assert_eq!(rpc.label_app.as_deref(), Some("mtu-out-of-range"));
        assert_eq!(
            rpc.path.as_deref(),
            Some("/ex:conf/ex:interface[ex:name='eth0']/ex:mtu")
        );
        assert_eq!(rpc.message.as_deref(), Some("mtu out of range"));
        assert_eq!(rpc.info_text("bad-element"), Some("mtu"));
        assert!(
            matches!(e.cause(), ConnectionError::Rpc { device, .. } if device == "pair-test"),
            "{e}"
        );
        assert!(
            client.is_usable(),
            "an rpc-error does not close the session"
        );
    }

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn rpc_error_multiple_errors() {
        let body = concat!(
            "<rpc-error><error-type>protocol</error-type><error-tag>bad-element</error-tag>",
            "<error-severity>error</error-severity><error-message>first</error-message></rpc-error>",
            "<rpc-error><error-type>application</error-type><error-tag>data-missing</error-tag>",
            "<error-severity>warning</error-severity><error-message>second</error-message></rpc-error>",
            "<rpc-error><error-type>rpc</error-type><error-tag>in-use</error-tag>",
            "<error-severity>error</error-severity><error-message>third</error-message></rpc-error>"
        );
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![("<lock", Rule::Body(body.to_owned()))],
        );
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = error(client.lock(IdDatastore::Running).await);
        let errors = rpc_errors(&e);
        assert_eq!(errors.len(), 3, "all rpc-errors are kept: {e}");
        let labels: Vec<RpcLabel> = errors.iter().map(|r| r.label.clone()).collect();
        assert_eq!(
            labels,
            vec![RpcLabel::BadElement, RpcLabel::DataMissing, RpcLabel::InUse]
        );
        let messages: Vec<Option<&str>> = errors.iter().map(|r| r.message.as_deref()).collect();
        assert_eq!(messages, vec![Some("first"), Some("second"), Some("third")]);
        assert_eq!(errors[1].severity, RpcSeverity::Warning);
    }

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn rpc_error_warning_only() {
        let body = concat!(
            "<rpc-error><error-type>application</error-type><error-tag>data-exists</error-tag>",
            "<error-severity>warning</error-severity><error-message>already present</error-message></rpc-error>",
            "<ok/>"
        );
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![("<lock", Rule::Body(body.to_owned()))],
        );
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let outcome = client.lock(IdDatastore::Running).await;
        assert!(outcome.is_ok(), "a lone warning is a success");
        let warnings = client.last_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].is_warning());
        assert_eq!(warnings[0].label, RpcLabel::DataExists);
        assert_eq!(warnings[0].message.as_deref(), Some("already present"));
        client
            .unlock(IdDatastore::Running)
            .await
            .expect("unlock without warning");
        assert!(
            client.last_warnings().is_empty(),
            "warnings are cleared at the next operation"
        );
    }

    // ================================================================== copy-config, delete-config

    // exigence: BRIEF-TEST-3
    // exigence-na: RFC6241-7.3-MUST-1 server rule; the client adds a local refusal (contract §4)
    #[tokio::test]
    async fn copy_config_same_source_target() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let e = error(
            client
                .copy_config(IdDatastore::Running, IdDatastore::Running)
                .await,
        );
        assert!(
            matches!(e.cause(), ConnectionError::DeniedOperation { .. }),
            "{e}"
        );
        assert!(
            rpcs_received(&bench.sim).is_empty(),
            "local refusal: nothing sent"
        );
        assert!(client.is_usable());
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn delete_config_running_refused_locally() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let e = error(client.delete_config(IdDatastore::Running).await);
        assert!(
            matches!(e.cause(), ConnectionError::DeniedOperation { .. }),
            "{e}"
        );
        assert!(
            rpcs_received(&bench.sim).is_empty(),
            "local refusal: nothing sent"
        );
        assert_eq!(
            config_of(&bench.sim, Datastore::Running),
            canonical_list(&xml(INITIAL_CONFIG).children)
        );
    }

    // ================================================================== lock, unlock

    // exigence: RFC6241-7.5-MUST-5, RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn lock_unlock_candidate() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let lock = client.lock(IdDatastore::Candidate).await;
        assert!(lock.is_ok(), "lock candidate");
        let unlock = client.unlock(IdDatastore::Candidate).await;
        assert!(unlock.is_ok(), "unlock candidate");
        assert_eq!(
            received_operations(&bench.sim),
            vec!["lock".to_owned(), "unlock".to_owned()]
        );
        let requests = rpcs_received(&bench.sim);
        let target = requests[0].1.children[0]
            .child(Some(NS_NC), "target")
            .and_then(|t| t.child(Some(NS_NC), "candidate"));
        assert!(
            target.is_some(),
            "<lock><target><candidate/></target></lock>"
        );
    }

    // exigence: RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn lock_refused_already_taken() {
        let bench = Bench::start(|_| {}).await;
        let mut holder = bench.open().await;
        let mut other = bench.open().await;
        holder
            .lock(IdDatastore::Candidate)
            .await
            .expect("lock of the holder");
        let e = error(other.lock(IdDatastore::Candidate).await);
        let errors = rpc_errors(&e);
        assert_eq!(errors.len(), 1, "{e}");
        assert_eq!(errors[0].label, RpcLabel::LockDenied);
        let expected = holder.id_session().to_string();
        assert_eq!(errors[0].info_text("session-id"), Some(expected.as_str()));
        assert!(other.is_usable());
    }

    // exigence: RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn unlock_without_lock() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        let e = error(client.unlock(IdDatastore::Candidate).await);
        let errors = rpc_errors(&e);
        assert_eq!(errors.len(), 1, "{e}");
        assert_eq!(errors[0].label, RpcLabel::OperationFailed);
        assert_eq!(errors[0].severity, RpcSeverity::Error);
    }

    // ================================================================== candidate

    // exigence: RFC6241-8.3.4.1-MUST-2
    #[tokio::test]
    async fn commit_candidate() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        client
            .edit_config(
                IdDatastore::Candidate,
                &load_name("pe-valid"),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
        assert_ne!(
            config_of(&bench.sim, Datastore::Running),
            config_of(&bench.sim, Datastore::Candidate),
            "before commit, running and candidate differ"
        );
        client.commit().await.expect("commit");
        let running = config_of(&bench.sim, Datastore::Running);
        assert_eq!(running, config_of(&bench.sim, Datastore::Candidate));
        let text: String = running.iter().map(NodeXml::serialize).collect();
        assert!(text.contains("pe-valid"), "{text}");
        assert_eq!(
            received_operations(&bench.sim),
            vec!["edit-config".to_owned(), "commit".to_owned()]
        );
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[tokio::test]
    async fn commit_refused_in_use() {
        let bench = Bench::start(|_| {}).await;
        let mut holder = bench.open().await;
        let mut client = bench.open().await;
        holder
            .lock(IdDatastore::Running)
            .await
            .expect("lock of running by the other session");
        client
            .edit_config(
                IdDatastore::Candidate,
                &load_name("pe-blocked"),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
        let e = error(client.commit().await);
        let errors = rpc_errors(&e);
        assert_eq!(errors.len(), 1, "{e}");
        assert_eq!(errors[0].label, RpcLabel::InUse);
        assert_eq!(
            config_of(&bench.sim, Datastore::Running),
            canonical_list(&xml(INITIAL_CONFIG).children),
            "running remains unchanged"
        );
        assert!(client.is_usable());
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn discard_changes() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        client
            .edit_config(
                IdDatastore::Candidate,
                &load_name("pe-abandoned"),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
        assert_ne!(
            config_of(&bench.sim, Datastore::Running),
            config_of(&bench.sim, Datastore::Candidate)
        );
        client.discard_changes().await.expect("discard-changes");
        assert_eq!(
            config_of(&bench.sim, Datastore::Candidate),
            config_of(&bench.sim, Datastore::Running)
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn validate_candidate() {
        let mut pair = pair_standard(&[CAP_BASE_1_0, CAP_CANDIDATE, CAP_VALIDATE], Vec::new());
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        assert!(client.capabilities().validate);
        let outcome = client.validate(IdDatastore::Candidate).await;
        assert!(outcome.is_ok(), "<ok/> expected");
        abandon(client);
        let observation = pair.terminate().await;
        let requests: Vec<NodeXml> = seen_messages(&observation)
            .iter()
            .filter(|m| m.contains("<rpc"))
            .map(|m| xml(m))
            .collect();
        assert_eq!(requests.len(), 1);
        let validation = requests[0].children.first().expect("validate");
        assert_eq!(validation.name, "validate");
        let source = validation
            .child(Some(NS_NC), "source")
            .and_then(|s| s.child(Some(NS_NC), "candidate"));
        assert!(
            source.is_some(),
            "<validate><source><candidate/></source></validate>"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn validate_capability_absent() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        assert!(!client.capabilities().validate);
        let e = error(client.validate(IdDatastore::Candidate).await);
        assert!(
            matches!(
                e.cause(),
                ConnectionError::AbsentCapability { capability } if capability.contains("validate")
            ),
            "{e}"
        );
        assert!(
            rpcs_received(&bench.sim).is_empty(),
            "local refusal: nothing sent"
        );
    }

    // ================================================================== sessions

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn close_session() {
        let bench = Bench::start(|_| {}).await;
        let mut client = bench.open().await;
        client
            .get_config(IdDatastore::Running, Some(&filter_conf()))
            .await
            .expect("get-config");
        assert_eq!(bench.sim.sessions_open(), 1);
        let closing = client.close_session().await;
        assert!(closing.is_ok(), "<ok/> expected");
        assert_eq!(
            wait_sessions(&bench.sim, 0).await,
            0,
            "session closed on the server side"
        );
        assert_eq!(
            received_operations(&bench.sim),
            vec!["get-config".to_owned(), "close-session".to_owned()]
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn kill_session() {
        let bench = Bench::start(|_| {}).await;
        let mut killer = bench.open().await;
        let mut victim = bench.open().await;
        assert_eq!(bench.sim.sessions_open(), 2);
        let outcome = killer.kill_session(victim.id_session()).await;
        assert!(outcome.is_ok(), "<ok/> expected");
        assert_eq!(wait_sessions(&bench.sim, 1).await, 1);
        let reading = tokio::time::timeout(
            Duration::from_secs(10),
            victim.get_config(IdDatastore::Running, None),
        )
        .await;
        assert!(
            matches!(reading, Ok(Err(_))),
            "the killed session no longer responds"
        );
        assert!(!victim.is_usable());
        assert!(killer.is_usable());
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn rpc_timeout_exceeded() {
        let mut pair = pair_standard(&[CAP_BASE_1_0], vec![("<get-config", Rule::Silent)]);
        let mut client = pair
            .open(Duration::from_secs(2), &caps_1_0())
            .await
            .expect("session");
        let e = error(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(
                e.cause(),
                ConnectionError::TimeoutExceeded { operation, .. } if operation == "get-config"
            ),
            "{e}"
        );
        assert!(!client.is_usable());
        let sequence = error(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(sequence.cause(), ConnectionError::ClosedSession),
            "{sequence}"
        );
        let closing = client.close_session().await;
        assert!(
            closing.is_ok(),
            "close_session on an unusable session returns Ok(())"
        );
        let observation = pair.terminate().await;
        let seen_items = seen_messages(&observation);
        let requests = seen_items.iter().filter(|m| m.contains("<rpc")).count();
        assert_eq!(
            requests, 1,
            "the unusable session sends nothing more : {seen_items:?}"
        );
        assert!(seen_items.iter().all(|m| !m.contains("close-session")));
        assert!(
            observation.flow_closed.load(Ordering::SeqCst),
            "transport closed"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn rpc_cancel_renders_session_unusable() {
        let mut pair = pair_standard(&[CAP_BASE_1_0], vec![("<get-config", Rule::Silent)]);
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let waiting = tokio::time::timeout(
            Duration::from_millis(100),
            client.get_config(IdDatastore::Running, None),
        )
        .await;
        assert!(waiting.is_err(), "the silent peer never responds");
        assert!(!client.is_usable(), "future dropped after sending");
        let sequence = error(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(sequence.cause(), ConnectionError::ClosedSession),
            "{sequence}"
        );
        let closing = client.close_session().await;
        assert!(
            closing.is_ok(),
            "close_session on an unusable session returns Ok(())"
        );
        let observation = pair.terminate().await;
        let seen_items = seen_messages(&observation);
        let requests = seen_items.iter().filter(|m| m.contains("<rpc")).count();
        assert_eq!(
            requests, 1,
            "the peer received only one request: {seen_items:?}"
        );
        assert!(seen_items.iter().all(|m| !m.contains("close-session")));
    }

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[tokio::test]
    async fn get_config_copies_inherited_xmlns() {
        let body =
            "<data xmlns:ex=\"urn:example:conf\"><ex:conf><ex:nom>a</ex:nom></ex:conf></data>";
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![("<get-config", Rule::Body(body.to_owned()))],
        );
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let bytes = client
            .get_config(IdDatastore::Running, None)
            .await
            .expect("get-config");
        let text = String::from_utf8(bytes).expect("UTF-8");
        let opening = text.split('>').next().unwrap_or_default().to_owned();
        assert!(text.starts_with("<ex:conf "), "{text}");
        assert!(text.ends_with("</ex:conf>"), "{text}");
        assert!(opening.contains("xmlns:ex=\"urn:example:conf\""), "{text}");
        assert!(
            opening.contains("xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\""),
            "{text}"
        );
        // The fragment parses on its own, without envelope.
        let root = xml(&text);
        assert_eq!(root.name, "conf");
        assert_eq!(root.namespace_names.as_deref(), Some(NS_CONF));
        assert_eq!(root.children.len(), 1);
        assert_eq!(root.children[0].text.as_deref(), Some("a"));
    }

    // exigence: RFC6241-4.1-MUST-2
    #[tokio::test]
    async fn rpc_unexpected_response_guards_rpc_error() {
        let xml_error = concat!(
            "<rpc-error><error-type>rpc</error-type><error-tag>missing-attribute</error-tag>",
            "<error-severity>error</error-severity><error-message>unreadable message-id</error-message></rpc-error>"
        );
        // 1. Wrong message-id, with an rpc-error.
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![(
                "<get-config",
                Rule::OtherId(xml_error.to_owned(), "99".to_owned()),
            )],
        );
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = error(client.get_config(IdDatastore::Running, None).await);
        match e.cause() {
            ConnectionError::UnexpectedResponse {
                received, errors, ..
            } => {
                assert_eq!(received.as_deref(), Some("99"));
                assert_eq!(errors.len(), 1, "{e}");
                assert_eq!(errors[0].label, RpcLabel::MissingAttribute);
                assert_eq!(errors[0].message.as_deref(), Some("unreadable message-id"));
            }
            other => panic!("UnexpectedResponse expected, got {other:?}"),
        }
        assert!(!client.is_usable());
        abandon(client);
        pair.terminate().await;

        // 2. Reply without message-id that carries an rpc-error.
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![("<get-config", Rule::WithoutId(xml_error.to_owned()))],
        );
        let mut client = pair
            .open(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = error(client.get_config(IdDatastore::Running, None).await);
        match e.cause() {
            ConnectionError::UnexpectedResponse {
                expected,
                received,
                errors,
            } => {
                assert_eq!(expected, "1");
                assert_eq!(received, &None);
                assert_eq!(errors.len(), 1, "{e}");
                assert_eq!(errors[0].label, RpcLabel::MissingAttribute);
            }
            other => panic!("UnexpectedResponse expected, got {other:?}"),
        }
        assert!(!client.is_usable());
    }

    // ================================================================== errors

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn named_device_error() {
        let bench = Bench::start(|c| c.with_candidate = false).await;
        let mut client = bench.open().await.with_name("pe-wp119");

        let denial = error(client.delete_config(IdDatastore::Running).await);
        let capability = error(client.get_config(IdDatastore::Candidate, None).await);
        let creation = b"<conf xmlns=\"urn:example:conf\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><interface nc:operation=\"create\"><name>eth0</name></interface></conf>";
        let server = error(
            client
                .edit_config(IdDatastore::Running, creation, &OptionsEdition::default())
                .await,
        );

        assert!(
            matches!(
                &denial,
                ConnectionError::Operation { device, operation, .. }
                    if device == "pe-wp119" && operation == "delete-config"
            ),
            "{denial}"
        );
        assert!(
            matches!(
                &capability,
                ConnectionError::Operation { device, operation, .. }
                    if device == "pe-wp119" && operation == "get-config"
            ),
            "{capability}"
        );
        assert!(
            matches!(
                &server,
                ConnectionError::Operation { device, operation, .. }
                    if device == "pe-wp119" && operation == "edit-config"
            ),
            "{server}"
        );
        assert!(
            matches!(server.cause(), ConnectionError::Rpc { .. }),
            "{server}"
        );
        let texts = [
            denial.to_string(),
            capability.to_string(),
            server.to_string(),
        ];
        let operations = ["delete-config", "get-config", "edit-config"];
        for (text, operation) in texts.iter().zip(operations) {
            assert!(text.contains("pe-wp119"), "{text}");
            assert!(text.contains(operation), "{text}");
        }
    }
}
