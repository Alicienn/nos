//! Failure scenarios of the gNMI client (WP510T): silent device,
//! cut during a `Set`, timeout, uncertain result, incoherent `Set`
//! response, no fallback and no retry after a write.
//!
//! Two targets: the gNMI simulator of the testkit (WP511, scheduled failures) and, for the
//! replies that the simulator cannot produce (wrong number of results, wrong order, unreadable protobuf,
//! corrupted JSON), a **fake gNMI server** written in this file with `tonic` (raw codec, TLS from the
//! testkit fixture): it answers the bytes the test gives it and records what it receives. The
//! protobuf of the replies is written by hand (field numbers of `gnmi.proto`).
//!
//! These tests are red as long as the client (WP510) and the simulator (WP511) are skeletons.
//! The time margins are wide (loaded machine); the durations only serve to prove that a
//! timeout is respected and that the executor is not frozen.

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use nos_connect::errors::{ConnectionError, WriteEffect};
    use nos_connect::gnmi::{
        ClientGnmi, GnmiDataType, GnmiEncoding, GnmiOrigin, GnmiParameters, GnmiPath, GnmiPathItem,
        GnmiUpdate, GnmiValue, PlanSet, VerificationTls,
    };
    use nos_connect::netconf_transport::{Secret, TransportTimeouts};
    use nos_testkit::sim_behaviors::Repetition;
    use nos_testkit::sim_gnmi::{
        ConfigGnmiSimulator, ControlValue, FixtureTls, GnmiAuthentication, GnmiEffect, GnmiFailure,
        GnmiIdentifier, GnmiSimulator, GnmiSimulatorHandle, GnmiTrigger, OptionsFixtureTls,
        RpcGnmi, SecretGnmi,
    };
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use prost::bytes::{Buf, BufMut};
    use tonic::body::Body as CorpsTonic;
    use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
    use tonic::codegen::{BoxFuture, Context, Poll, Service, http};
    use tonic::server::{Grpc, NamedService, UnaryService};
    use tonic::transport::{Identity, Server, ServerTlsConfig};
    use tonic::{Request, Response, Status};

    const PWD: &str = "mdp-de-test-7f3a91";
    const YANG_NETWORK: &str = r#"
module t-reseau {
  yang-version 1.1; namespace "urn:nos:test:reseau"; prefix tr;
  container systeme {
    leaf nom-hote { type string; }
  }
  list vlan {
    key nom;
    leaf nom { type string; }
    leaf description { type string; }
  }
}
"#;

    macro_rules! jv {
        ($text:expr) => {
            ControlValue::JsonIetf($text.as_bytes().to_vec())
                .to_json()
                .expect("Valid test JSON")
        };
    }

    fn ctx() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        CTX.get_or_init(|| {
            let c = ContextBuilder::new()
                .add_module_text(YANG_NETWORK, FormatSource::Yang)
                .expect("module t-reseau")
                .compile()
                .expect("compilation");
            Arc::new(c)
        })
        .clone()
    }

    fn error<T: std::fmt::Debug>(outcome: Result<T, ConnectionError>) -> ConnectionError {
        match outcome {
            Err(e) => e,
            Ok(v) => panic!("an error was expected, got {v:?}"),
        }
    }

    fn operation(e: &ConnectionError) -> &str {
        match e {
            ConnectionError::Operation { operation, .. } => operation,
            _ => "",
        }
    }

    fn el(name: &str) -> GnmiPathItem {
        GnmiPathItem::new(name)
    }

    fn oc(elements: Vec<GnmiPathItem>) -> GnmiPath {
        GnmiPath {
            origin: GnmiOrigin::Openconfig,
            elements,
        }
    }

    fn update(path: GnmiPath, json: &str) -> GnmiUpdate {
        GnmiUpdate {
            path,
            value: GnmiValue::JsonIetf(json.as_bytes().to_vec()),
        }
    }

    fn vlan_path(name: &str) -> GnmiPath {
        oc(vec![GnmiPathItem::new("vlan").with_key("nom", name)])
    }

    /// Simple plan: one update.
    fn plan_simple() -> PlanSet {
        PlanSet {
            updates: vec![update(oc(vec![el("systeme"), el("nom-hote")]), "\"pe2\"")],
            ..PlanSet::default()
        }
    }

    /// Two-operation plan: one delete then one update.
    fn plan_two() -> PlanSet {
        PlanSet {
            deletions: vec![vlan_path("v21")],
            updates: vec![update(oc(vec![el("systeme"), el("nom-hote")]), "\"pe2\"")],
            ..PlanSet::default()
        }
    }

    struct Bench {
        sim: GnmiSimulatorHandle,
        tls: FixtureTls,
    }

    async fn bench() -> Bench {
        let tls = FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS");
        let mut c = ConfigGnmiSimulator::new_value("sim-test", tls.identity_server());
        c.authentication = GnmiAuthentication::Credentials(vec![GnmiIdentifier {
            user: "admin".to_owned(),
            password: SecretGnmi::new(PWD),
        }]);
        c.timestamp_fixed_ns = Some(1_700_000_000_000_000_000);
        c.data_initial.insert(
            "openconfig".to_owned(),
            jv!(r#"{"systeme":{"nom-hote":"pe1"},"vlan":[{"nom":"v20"},{"nom":"v21"}]}"#),
        );
        let sim = GnmiSimulator::start(c).await.expect("simulateur");
        Bench { sim, tls }
    }

    fn params_port(tls: &FixtureTls, port: u16, timeouts: TransportTimeouts) -> GnmiParameters {
        GnmiParameters::new(
            "eos-test",
            "127.0.0.1",
            "localhost",
            VerificationTls::Authority(tls.pem_authority.clone()),
            "admin",
            Secret::new(PWD.to_owned()),
        )
        .with_port(port)
        .with_timeouts(timeouts)
    }

    fn timeouts(connection: u64, response: u64) -> TransportTimeouts {
        TransportTimeouts {
            connection: Duration::from_secs(connection),
            response: Duration::from_secs(response),
        }
    }

    fn params(b: &Bench, d: TransportTimeouts) -> GnmiParameters {
        params_port(&b.tls, b.sim.address().port(), d)
    }

    fn failure(rpc: RpcGnmi, effect: GnmiEffect, repetition: Repetition) -> GnmiFailure {
        GnmiFailure {
            trigger: GnmiTrigger::Rpc(rpc),
            effect,
            repetition,
        }
    }

    // ------------------------------------------------------------------ fake gNMI server

    fn varint(mut v: u64) -> Vec<u8> {
        let mut output = Vec::new();
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                output.push(byte);
                return output;
            }
            output.push(byte | 0x80);
        }
    }

    fn field_len(number_value: u32, content: &[u8]) -> Vec<u8> {
        let mut output = varint(u64::from(number_value) << 3 | 2);
        output.extend(varint(content.len() as u64));
        output.extend_from_slice(content);
        output
    }

    fn field_var(number_value: u32, value: u64) -> Vec<u8> {
        let mut output = varint(u64::from(number_value) << 3);
        output.extend(varint(value));
        output
    }

    /// `Path` with a single `name` element (`elem` = field 3, `PathElem.name` = field 1).
    fn path(name: &str) -> Vec<u8> {
        field_len(3, &field_len(1, name.as_bytes()))
    }

    /// `SetResponse` with one `UpdateResult` per operation (`op`: 1 delete, 2 replace, 3 update).
    fn set_response(operations: &[u64]) -> Vec<u8> {
        let mut output = Vec::new();
        for (i, op) in operations.iter().enumerate() {
            let mut outcome = field_len(2, &path(&format!("n{i}")));
            outcome.extend(field_var(4, *op));
            output.extend(field_len(2, &outcome));
        }
        output.extend(field_var(4, 1_700_000_000_000_000_000));
        output
    }

    /// `CapabilityResponse`: version 0.10.0, encoding `JSON_IETF` (4).
    fn capabilities_response() -> Vec<u8> {
        let mut output = field_len(3, b"0.10.0");
        output.extend(field_len(2, &[4]));
        output
    }

    /// `GetResponse` of a notification: `/system` in `json_ietf_val`.
    fn get_response(json: &[u8]) -> Vec<u8> {
        let mut path_prefix = field_len(2, b"openconfig");
        path_prefix.extend(path("x")[..0].iter());
        let value_typed = field_len(11, json);
        let mut update = field_len(1, &path("systeme"));
        update.extend(field_len(3, &value_typed));
        let mut notification = field_var(1, 1_700_000_000_000_000_000);
        notification.extend(field_len(2, &path_prefix));
        notification.extend(field_len(4, &update));
        field_len(1, &notification)
    }

    struct RawCodec;
    struct RawEncoder;
    struct RawDecoder;

    impl Codec for RawCodec {
        type Encode = Vec<u8>;
        type Decode = Vec<u8>;
        type Encoder = RawEncoder;
        type Decoder = RawDecoder;

        fn encoder(&mut self) -> RawEncoder {
            RawEncoder
        }

        fn decoder(&mut self) -> RawDecoder {
            RawDecoder
        }
    }

    impl Encoder for RawEncoder {
        type Item = Vec<u8>;
        type Error = Status;

        fn encode(&mut self, item: Vec<u8>, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
            dst.put_slice(&item);
            Ok(())
        }
    }

    impl Decoder for RawDecoder {
        type Item = Vec<u8>;
        type Error = Status;

        fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Vec<u8>>, Status> {
            let mut bytes = vec![0u8; src.remaining()];
            src.copy_to_slice(&mut bytes);
            Ok(Some(bytes))
        }
    }

    #[derive(Default)]
    struct FakeState {
        set_response: Mutex<Vec<u8>>,
        get_response: Mutex<Vec<u8>>,
        sets_received: Mutex<Vec<Vec<u8>>>,
    }

    struct Responder {
        state: Arc<FakeState>,
        method: String,
    }

    impl UnaryService<Vec<u8>> for Responder {
        type Response = Vec<u8>;
        type Future =
            Pin<Box<dyn std::future::Future<Output = Result<Response<Vec<u8>>, Status>> + Send>>;

        fn call(&mut self, request: Request<Vec<u8>>) -> Self::Future {
            let state = self.state.clone();
            let method = self.method.clone();
            let body = request.into_inner();
            Box::pin(async move {
                match method.as_str() {
                    "Capabilities" => Ok(Response::new(capabilities_response())),
                    "Set" => {
                        if let Ok(mut v) = state.sets_received.lock() {
                            v.push(body);
                        }
                        let rep = state
                            .set_response
                            .lock()
                            .map(|r| r.clone())
                            .unwrap_or_default();
                        Ok(Response::new(rep))
                    }
                    "Get" => {
                        let rep = state
                            .get_response
                            .lock()
                            .map(|r| r.clone())
                            .unwrap_or_default();
                        Ok(Response::new(rep))
                    }
                    _ => Err(Status::unimplemented("not handled by the fake server")),
                }
            })
        }
    }

    #[derive(Clone)]
    struct FakeGnmi {
        state: Arc<FakeState>,
    }

    impl NamedService for FakeGnmi {
        const NAME: &'static str = "gnmi.gNMI";
    }

    impl Service<http::Request<CorpsTonic>> for FakeGnmi {
        type Response = http::Response<CorpsTonic>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, request: http::Request<CorpsTonic>) -> Self::Future {
            let state = self.state.clone();
            Box::pin(async move {
                let method = request
                    .uri()
                    .path()
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let mut grpc = Grpc::new(RawCodec);
                Ok(grpc.unary(Responder { state, method }, request).await)
            })
        }
    }

    struct Fake {
        port: u16,
        tls: FixtureTls,
        state: Arc<FakeState>,
        _stop: tokio::sync::oneshot::Sender<()>,
    }

    async fn fake_server() -> Fake {
        let tls = FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS");
        let reserve = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
        let port = reserve.local_addr().expect("adresse").port();
        drop(reserve);
        let state = Arc::new(FakeState::default());
        let identity = Identity::from_pem(&tls.certificate_pem, tls.private_key_pem.value());
        let server = Server::builder()
            .tls_config(ServerTlsConfig::new().identity(identity))
            .expect("fake server TLS configuration")
            .add_service(FakeGnmi {
                state: state.clone(),
            });
        let (stopping, waiting) = tokio::sync::oneshot::channel::<()>();
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        tokio::spawn(async move {
            let _ = server
                .serve_with_shutdown(address, async {
                    let _ = waiting.await;
                })
                .await;
        });
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Fake {
            port,
            tls,
            state,
            _stop: stopping,
        }
    }

    async fn client_false(f: &Fake) -> ClientGnmi {
        ClientGnmi::connect(params_port(&f.tls, f.port, timeouts(10, 20)))
            .await
            .expect("connection to fake server")
    }

    // ================================================================== simulator

    // exigence: BRIEF-TEST-6, gNMI-spec-3.3-MUST-1
    #[tokio::test]
    async fn f01_failure_silent_device() {
        let b = bench().await;
        let mut client = ClientGnmi::connect(params(&b, timeouts(10, 1)))
            .await
            .expect("connexion")
            .with_schema(ctx());
        b.sim.define_failures(vec![failure(
            RpcGnmi::Get,
            GnmiEffect::Silent,
            Repetition::Always,
        )]);
        // A heartbeat runs during the wait: the executor is not frozen.
        let heartbeats = Arc::new(AtomicU64::new(0));
        let b2 = heartbeats.clone();
        let tick = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                b2.fetch_add(1, Ordering::SeqCst);
            }
        });
        let start = Instant::now();
        let outcome = client
            .read(&[oc(vec![el("systeme")])], GnmiDataType::Config)
            .await;
        let elapsed = start.elapsed();
        tick.abort();
        let e = error(outcome);
        assert_eq!(operation(&e), "get", "{e:?}");
        match e.cause() {
            ConnectionError::TimeoutExceeded { operation, .. } => assert_eq!(operation, "get"),
            other => panic!("Expected DelaiDepasse, got {other:?}"),
        }
        // The configured timeout (1 s) is respected: neither immediately nor never.
        assert!(elapsed >= Duration::from_millis(800), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
        assert!(heartbeats.load(Ordering::SeqCst) >= 10, "executor frozen");
        // A read writes nothing.
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.2-MUST-1
    #[tokio::test]
    async fn f01b_silent_device_from_connection() {
        let b = bench().await;
        b.sim.define_failures(vec![failure(
            RpcGnmi::Capabilities,
            GnmiEffect::Silent,
            Repetition::Always,
        )]);
        let start = Instant::now();
        let e = error(ClientGnmi::connect(params(&b, timeouts(1, 20))).await);
        let elapsed = start.elapsed();
        assert_eq!(operation(&e), "connexion", "{e:?}");
        assert!(
            matches!(e.cause(), ConnectionError::TimeoutExceeded { .. }),
            "{e:?}"
        );
        assert!(elapsed >= Duration::from_millis(800), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn f02_outage_network_during_set() {
        let b = bench().await;
        let mut client = ClientGnmi::connect(params(&b, timeouts(10, 20)))
            .await
            .expect("connexion");
        // The simulator applies the transaction, then cuts the connection before the reply.
        b.sim.define_failures(vec![failure(
            RpcGnmi::Set,
            GnmiEffect::CutAfterApply,
            Repetition::Once,
        )]);
        let e = error(client.apply(&plan_simple()).await);
        assert_eq!(operation(&e), "set", "{e:?}");
        match e.cause() {
            ConnectionError::GnmiStatus { details, .. } => {
                assert!(details.contains("uncertain result"), "{details}");
            }
            other => panic!("Expected GnmiStatut, got {other:?}"),
        }
        assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
        assert!(!client.is_usable());
        // The change did take place: the result had to be re-read, not replayed.
        let data = b.sim.data("openconfig").expect("données");
        assert_eq!(data["systeme"]["nom-hote"], "pe2");
        // No retry: one `Set`, and any later call is refused without sending anything.
        let next = error(client.apply(&plan_simple()).await);
        assert!(
            matches!(next.cause(), ConnectionError::ClosedSession),
            "{next:?}"
        );
        let reading = error(
            client
                .read(&[oc(vec![el("systeme")])], GnmiDataType::Config)
                .await,
        );
        assert!(
            matches!(reading.cause(), ConnectionError::ClosedSession),
            "{reading:?}"
        );
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 1);
        assert_eq!(b.sim.counter_requests(RpcGnmi::Get), 0);
        // An unusable session closes without error.
        assert!(client.close().await.is_ok());
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn f03_timeout_during_set_is_uncertain() {
        let b = bench().await;
        let mut client = ClientGnmi::connect(params(&b, timeouts(10, 1)))
            .await
            .expect("connexion");
        b.sim.define_failures(vec![failure(
            RpcGnmi::Set,
            GnmiEffect::Silent,
            Repetition::Always,
        )]);
        let start = Instant::now();
        let e = error(client.apply(&plan_simple()).await);
        let elapsed = start.elapsed();
        assert_eq!(operation(&e), "set", "{e:?}");
        match e.cause() {
            ConnectionError::TimeoutExceeded { operation, .. } => assert_eq!(operation, "set"),
            other => panic!("Expected DelaiDepasse, got {other:?}"),
        }
        assert!(elapsed >= Duration::from_millis(800), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
        // The request left without a reply: uncertain, session unusable, no retry.
        assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
        assert!(!client.is_usable());
        let next = error(client.apply(&plan_simple()).await);
        assert!(
            matches!(next.cause(), ConnectionError::ClosedSession),
            "{next:?}"
        );
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 1);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn f04_denial_after_application_does_not_lie_to_client() {
        let b = bench().await;
        let mut client = ClientGnmi::connect(params(&b, timeouts(10, 20)))
            .await
            .expect("connexion");
        // Deliberate lie of the simulator: "INVALID_ARGUMENT" although everything is applied.
        b.sim.define_failures(vec![failure(
            RpcGnmi::Set,
            GnmiEffect::StatusAfterApplication {
                code: 3,
                message: "refusé".to_owned(),
            },
            Repetition::Once,
        )]);
        let e = error(client.apply(&plan_simple()).await);
        // The client returns the received code as is; the contract's table says "unchanged" for code 3.
        assert!(
            matches!(e.cause(), ConnectionError::GnmiStatus { code: 3, .. }),
            "{e:?}"
        );
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        // This is why M4 re-reads the device: here the configuration changed despite the refusal.
        let data = b.sim.data("openconfig").expect("données");
        assert_eq!(data["systeme"]["nom-hote"], "pe2");
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 1);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn f05_denial_definitive_keeps_session() {
        let b = bench().await;
        let mut client = ClientGnmi::connect(params(&b, timeouts(10, 20)))
            .await
            .expect("connexion");
        b.sim.define_failures(vec![failure(
            RpcGnmi::Set,
            GnmiEffect::Status {
                code: 7,
                message: "interdit".to_owned(),
            },
            Repetition::Once,
        )]);
        let e = error(client.apply(&plan_simple()).await);
        assert!(
            matches!(e.cause(), ConnectionError::GnmiStatus { code: 7, .. }),
            "{e:?}"
        );
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        assert!(client.is_usable());
        // The failure is used up: the next write succeeds on the same session.
        assert!(client.apply(&plan_simple()).await.is_ok());
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 2);
    }

    // exigence: BRIEF-TEST-6, BRIEF-SEC-1
    #[tokio::test]
    async fn f06_device_unreachable_and_connection_refused() {
        // Closed port: the stopped simulator no longer answers.
        let b = bench().await;
        let tls = b.tls.clone();
        let port = b.sim.address().port();
        b.sim.stop().await;
        let e = error(ClientGnmi::connect(params_port(&tls, port, timeouts(5, 5))).await);
        assert_eq!(operation(&e), "connexion", "{e:?}");
        assert!(
            matches!(e.cause(), ConnectionError::Network { .. }),
            "{e:?}"
        );
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        // TCP connection closed before the TLS handshake: network error, never a rejected certificate
        // nor a plaintext connection.
        let b = bench().await;
        b.sim.define_failures(vec![GnmiFailure {
            trigger: GnmiTrigger::Always,
            effect: GnmiEffect::RefuseConnection,
            repetition: Repetition::Always,
        }]);
        let e = error(ClientGnmi::connect(params(&b, timeouts(5, 5))).await);
        assert!(
            matches!(
                e.cause(),
                ConnectionError::Network { .. } | ConnectionError::TimeoutExceeded { .. }
            ),
            "{e:?}"
        );
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.3-MUST-1
    #[tokio::test]
    async fn f07_outage_during_get() {
        let b = bench().await;
        let mut client = ClientGnmi::connect(params(&b, timeouts(10, 5)))
            .await
            .expect("connexion")
            .with_schema(ctx());
        b.sim.define_failures(vec![failure(
            RpcGnmi::Get,
            GnmiEffect::CutConnection,
            Repetition::Once,
        )]);
        let e = error(
            client
                .read(&[oc(vec![el("systeme")])], GnmiDataType::Config)
                .await,
        );
        assert_eq!(operation(&e), "get", "{e:?}");
        // No fallback to plaintext, no panic: a typed error; a read writes nothing.
        assert!(
            !matches!(e.cause(), ConnectionError::InvalidCertificate { .. }),
            "{e:?}"
        );
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 0);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn f08_set_response_timeout_short_but_just() {
        // Simulator latency (1.5 s) shorter than the timeout (20 s): the `Set` succeeds.
        let b = bench().await;
        b.sim.define_failures(vec![failure(
            RpcGnmi::Set,
            GnmiEffect::Timeout(Duration::from_millis(1500)),
            Repetition::Always,
        )]);
        let mut client = ClientGnmi::connect(params(&b, timeouts(10, 20)))
            .await
            .expect("connexion");
        let start = Instant::now();
        let r = client.apply(&plan_simple()).await.expect("Slow Set");
        assert!(start.elapsed() >= Duration::from_millis(1400));
        assert_eq!(r.operations.len(), 1);
        assert!(client.is_usable());
        // Timeout (1 s) shorter than the latency (3 s): uncertain.
        b.sim.define_failures(vec![failure(
            RpcGnmi::Set,
            GnmiEffect::Timeout(Duration::from_secs(3)),
            Repetition::Always,
        )]);
        let mut pressed = ClientGnmi::connect(params(&b, timeouts(10, 1)))
            .await
            .expect("connexion");
        let e = error(pressed.apply(&plan_simple()).await);
        assert!(
            matches!(e.cause(), ConnectionError::TimeoutExceeded { .. }),
            "{e:?}"
        );
        assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
    }

    // ================================================================== fake server

    // exigence: gNMI-spec-3.4-MUST-5, BRIEF-SIG-1
    #[tokio::test]
    async fn f10_fake_server_coherent_response_accepted() {
        let f = fake_server().await;
        *f.state.set_response.lock().expect("verrou") = set_response(&[1, 3]);
        let mut client = client_false(&f).await;
        let r = client
            .apply(&plan_two())
            .await
            .expect("consistent response");
        assert_eq!(r.operations.len(), 2);
        // The fake server received exactly one `SetRequest`.
        assert_eq!(f.state.sets_received.lock().expect("verrou").len(), 1);
        assert!(client.is_usable());
    }

    // exigence: gNMI-spec-3.4-MUST-5, gNMI-spec-3.4.3-MUST-1, BRIEF-SIG-1
    #[tokio::test]
    async fn f11_set_response_incoherent_result_count() {
        // Two-operation plan: one result, or three, or none.
        for operations in [vec![1u64], vec![1, 3, 3], vec![]] {
            let f = fake_server().await;
            *f.state.set_response.lock().expect("verrou") = set_response(&operations);
            let mut client = client_false(&f).await;
            let e = error(client.apply(&plan_two()).await);
            assert_eq!(operation(&e), "set", "{e:?}");
            assert!(
                matches!(e.cause(), ConnectionError::InvalidSetResponse { .. }),
                "{} result(s): {e:?}",
                operations.len()
            );
            // The request left: the effect is uncertain, the session is unusable, no replay.
            assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
            assert!(!client.is_usable());
            assert_eq!(f.state.sets_received.lock().expect("verrou").len(), 1);
            let next = error(client.apply(&plan_two()).await);
            assert!(
                matches!(next.cause(), ConnectionError::ClosedSession),
                "{next:?}"
            );
            assert_eq!(f.state.sets_received.lock().expect("verrou").len(), 1);
        }
    }

    // exigence: gNMI-spec-3.4-MUST-5, gNMI-spec-3.4-MUST-1
    #[tokio::test]
    async fn f12_set_response_incoherent_result_order() {
        // The plan is `delete` then `update`; the reply says `update` then `delete`.
        let f = fake_server().await;
        *f.state.set_response.lock().expect("verrou") = set_response(&[3, 1]);
        let mut client = client_false(&f).await;
        let e = error(client.apply(&plan_two()).await);
        assert!(
            matches!(e.cause(), ConnectionError::InvalidSetResponse { .. }),
            "{e:?}"
        );
        assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
        assert!(!client.is_usable());
    }

    // exigence: gNMI-spec-3.4-MUST-5, BRIEF-TEST-7
    #[tokio::test]
    async fn f13_set_response_protobuf_unreadable() {
        for bytes in [
            vec![0x12u8, 0xff, 0xff, 0xff, 0xff, 0x0f],
            vec![0xffu8],
            vec![0x12u8, 0x05, 0x01],
        ] {
            let f = fake_server().await;
            *f.state.set_response.lock().expect("verrou") = bytes.clone();
            let mut client = client_false(&f).await;
            let e = error(client.apply(&plan_two()).await);
            // After sending, an unreadable reply is `InvalidSetResponse` (never `InvalidGnmiResponse`).
            assert!(
                matches!(e.cause(), ConnectionError::InvalidSetResponse { .. }),
                "{bytes:?} : {e:?}"
            );
            assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
            assert!(!client.is_usable());
        }
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, BRIEF-TEST-7, gNMI-spec-3.3-MUST-1
    #[tokio::test]
    async fn f14_get_json_corrupted_or_protobuf_unreadable() {
        let paths = [oc(vec![el("systeme")])];
        // Corrupted JSON in a well-formed notification: `InvalidGnmiResponse`.
        for json in [
            &b"{\"nom-hote\": "[..],
            &b"\xff\xfe"[..],
            &b"{\"inconnu\":1}"[..],
        ] {
            let f = fake_server().await;
            *f.state.get_response.lock().expect("verrou") = get_response(json);
            let mut client = client_false(&f).await.with_schema(ctx());
            let e = error(client.read(&paths, GnmiDataType::Config).await);
            assert_eq!(operation(&e), "get", "{e:?}");
            assert!(
                matches!(e.cause(), ConnectionError::InvalidGnmiResponse { .. }),
                "{json:?} : {e:?}"
            );
        }
        // Unreadable protobuf.
        let f = fake_server().await;
        *f.state.get_response.lock().expect("verrou") = vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f];
        let mut client = client_false(&f).await.with_schema(ctx());
        let e = error(client.read(&paths, GnmiDataType::Config).await);
        assert!(
            matches!(e.cause(), ConnectionError::InvalidGnmiResponse { .. }),
            "{e:?}"
        );
        // Valid reply: the read passes, and the requested encoding is indeed `JSON_IETF`.
        let f = fake_server().await;
        *f.state.get_response.lock().expect("verrou") = get_response(b"{\"nom-hote\":\"pe1\"}");
        let mut client = client_false(&f).await.with_schema(ctx());
        let a = client
            .read(&paths, GnmiDataType::Config)
            .await
            .expect("valid response");
        assert!(a.size() > 0);
        assert_eq!(
            client.capabilities_negotiated().encodings,
            vec![GnmiEncoding::JsonIetf]
        );
    }
}
