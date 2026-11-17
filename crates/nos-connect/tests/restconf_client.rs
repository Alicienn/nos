//! Locked acceptance tests (WP1120T): native RESTCONF client of `nos-connect`
//! (`nos_connect::restconf_client`, RFC 8040, RFC 8072, RFC 7951, RFC 8650).
//!
//! The tests are played against the RESTCONF simulator of the testkit
//! (`nos_testkit::sim_restconf`) on the loopback interface. The simulator journal (method, path
//! and query, body) is the independent oracle: what the client claims to have done is compared with
//! what the server received. Every credential and identifier is drawn at random at run time.
//!
//! The simulator is driven through the reserved `nos-sim:*` members of `initial_data`
//! (`options`, `rpcs`, `notifications`, `modules`), see the report of WP1119T.
//!
//! Reading choices (see the report):
//! - the `path` given to `get_config` / `get_state` is a RESTCONF data resource identifier
//!   relative to `{+restconf}/data/`, without a leading slash (`example-sys:system`);
//!   `invoke_rpc` takes `module:operation`; `subscribe_events` takes the absolute stream path
//!   (`/streams/NETCONF/JSON`);
//! - one request is made for one call (no automatic retry), so a fault injected "for the next
//!   request" always hits the request under test once a first read has been made;
//! - a mutual-TLS success cannot be tested against the simulator (it cannot sign a client
//!   certificate): the positive case only checks that an identity is accepted by the
//!   configuration, the negative case that an unknown identity is refused.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::io::Write;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_connect::netconf_transport::Secret;
    use nos_connect::restconf_client::{
        RESTCONF_MAX_BODY_BYTES, RestconfAuth, RestconfClient, RestconfConfig,
        RestconfContentQuery, RestconfError, RestconfQuery, RestconfReadResult, RestconfTls,
    };
    use nos_data::diff::{Difference, diff};
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_testkit::sim_restconf::{
        RestconfLogEntry, SimRestconf, SimRestconfConfig, SimRestconfHandle, SimulatedFailure,
    };
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio_rustls::TlsAcceptor;

    // ------------------------------------------------------------------------------------
    // Schema, random values, trees
    // ------------------------------------------------------------------------------------

    const SCHEMA: &str = r#"
module example-sys {
  yang-version 1.1;
  namespace "urn:nos:test:example-sys";
  prefix es;
  container system {
    leaf hostname { type string; }
    leaf counter { type uint64; }
    leaf delta { type int64; }
    container ntp { leaf server-address { type string; } }
    list user {
      key name;
      leaf name { type string; }
      leaf role { type string; }
    }
  }
  container system-state {
    config false;
    leaf uptime { type uint32; }
  }
}
"#;

    const WAIT: Duration = Duration::from_secs(10);

    type Users<'a> = &'a [(&'a str, Option<&'a str>)];
    type Sent = (String, String, String);

    fn ctx() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        CTX.get_or_init(|| {
            let context = ContextBuilder::new()
                .add_module_text(SCHEMA, FormatSource::Yang)
                .expect("test module")
                .compile()
                .expect("test schema compiles");
            Arc::new(context)
        })
        .clone()
    }

    fn rnd(prefix: &str) -> String {
        let mut hasher = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        hasher.write_u128(nanos);
        format!("{prefix}-{:016x}", hasher.finish())
    }

    fn b64(input: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in input.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    out.push(char::from(T[((n >> (18 - i * 6)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn p(text: &str) -> DataPath {
        DataPath::parse(text).expect("test data path")
    }

    /// Tree of the test schema: hostname, optional NTP server, list entries (name, optional role).
    fn tree_of(host: &str, ntp: Option<&str>, users: Users<'_>) -> DataTree {
        let mut tree = DataTree::new(ctx());
        tree.define_text(&p("/example-sys:system/hostname"), host)
            .expect("hostname");
        if let Some(server) = ntp {
            tree.define_text(&p("/example-sys:system/ntp/server-address"), server)
                .expect("ntp");
        }
        for (name, role) in users {
            let base = format!("/example-sys:system/user[name='{name}']");
            match role {
                Some(r) => tree
                    .define_text(&p(&format!("{base}/role")), r)
                    .expect("role"),
                None => {
                    tree.create(&p(&base)).expect("entry");
                }
            }
        }
        tree
    }

    /// JSON content of `example-sys:system` matching [`tree_of`].
    fn system_json(host: &str, ntp: Option<&str>, users: Users<'_>) -> Value {
        let mut system = serde_json::Map::new();
        system.insert("hostname".to_owned(), json!(host));
        if let Some(server) = ntp {
            system.insert("ntp".to_owned(), json!({ "server-address": server }));
        }
        if !users.is_empty() {
            let entries: Vec<Value> = users
                .iter()
                .map(|(name, role)| match role {
                    Some(r) => json!({ "name": name, "role": r }),
                    None => json!({ "name": name }),
                })
                .collect();
            system.insert("user".to_owned(), Value::Array(entries));
        }
        Value::Object(system)
    }

    fn sim_data(host: &str, ntp: Option<&str>, users: Users<'_>) -> Value {
        json!({
            "example-sys:system": system_json(host, ntp, users),
            "example-sys:system-state": { "uptime": 4242 },
            "nos-sim:options": { "nonconfig": ["example-sys:system-state"] }
        })
    }

    fn with_member(mut data: Value, key: &str, value: Value) -> Value {
        data.as_object_mut().unwrap().insert(key.to_owned(), value);
        data
    }

    fn with_options(data: Value, options: &Value) -> Value {
        let mut merged = data["nos-sim:options"].as_object().unwrap().clone();
        for (k, v) in options.as_object().unwrap() {
            merged.insert(k.clone(), v.clone());
        }
        with_member(data, "nos-sim:options", Value::Object(merged))
    }

    fn same(a: &DataTree, b: &DataTree) -> bool {
        diff(a, b).expect("comparable trees").is_empty()
    }

    fn difference(a: &DataTree, b: &DataTree) -> Difference {
        diff(a, b).expect("diff of test trees")
    }

    // ------------------------------------------------------------------------------------
    // Simulator and client helpers
    // ------------------------------------------------------------------------------------

    async fn start(config: SimRestconfConfig) -> SimRestconfHandle {
        SimRestconf::start(config).await.expect("simulator starts")
    }

    async fn start_data(data: Value) -> SimRestconfHandle {
        start(SimRestconfConfig {
            initial_data: data,
            ..SimRestconfConfig::default()
        })
        .await
    }

    fn cfg(handle: &SimRestconfHandle) -> RestconfConfig {
        RestconfConfig {
            device: "device-under-test".to_owned(),
            base_url: format!("https://localhost:{}", handle.address().port()),
            tls: RestconfTls::CaPem {
                ca_pem: handle.ca_pem().to_vec(),
                client_cert_pem: None,
                client_key_pem: None,
            },
            auth: RestconfAuth::None,
            timeout: WAIT,
            max_body_bytes: RESTCONF_MAX_BODY_BYTES,
        }
    }

    async fn new_client(handle: &SimRestconfHandle) -> RestconfClient {
        RestconfClient::connect(cfg(handle))
            .await
            .expect("client connects")
    }

    async fn read_system(client: &RestconfClient) -> Result<RestconfReadResult, RestconfError> {
        client
            .get_config(&ctx(), "example-sys:system", RestconfQuery::default())
            .await
    }

    /// Connects then reads: the first error of either step.
    async fn try_read(config: RestconfConfig) -> Result<RestconfReadResult, RestconfError> {
        let client = RestconfClient::connect(config).await?;
        read_system(&client).await
    }

    async fn writes(handle: &SimRestconfHandle) -> Vec<RestconfLogEntry> {
        handle
            .log()
            .await
            .into_iter()
            .filter(|e| !matches!(e.method.as_str(), "GET" | "HEAD" | "OPTIONS"))
            .collect()
    }

    fn strings_of(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::String(s) => out.push(s.clone()),
            Value::Array(items) => items.iter().for_each(|v| strings_of(v, out)),
            Value::Object(map) => map.values().for_each(|v| strings_of(v, out)),
            _ => {}
        }
    }

    fn find_seq(value: &Value) -> Option<i64> {
        match value {
            Value::Object(map) => map
                .get("seq")
                .and_then(Value::as_i64)
                .or_else(|| map.values().find_map(find_seq)),
            Value::Array(items) => items.iter().find_map(find_seq),
            _ => None,
        }
    }

    fn pct_decode(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz");
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn query_params(path: &str) -> Vec<(String, String)> {
        path.split_once('?')
            .map(|(_, q)| {
                q.split('&')
                    .map(|pair| {
                        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                        (pct_decode(k), pct_decode(v))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn has_param(set: &[(String, String)], key: &str, value: &str) -> bool {
        set.iter().any(|(k, v)| k == key && v == value)
    }

    // ------------------------------------------------------------------------------------
    // TLS material of the tests (private authority, mini server)
    // ------------------------------------------------------------------------------------

    fn make_ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
        let key = KeyPair::generate().expect("CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        CertifiedIssuer::self_signed(params, key).expect("CA certificate")
    }

    /// Minimal TLS server answering every request with the given raw HTTP response.
    struct MiniServer {
        address: SocketAddr,
        ca_pem: Vec<u8>,
        task: JoinHandle<()>,
    }

    impl Drop for MiniServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn mini_server(response: String) -> MiniServer {
        let ca = make_ca("restconf test mini authority");
        let key = KeyPair::generate().expect("server key");
        let mut params =
            CertificateParams::new(vec!["localhost".to_owned()]).expect("server params");
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let cert = params.signed_by(&key, &ca).expect("server certificate");
        let der: CertificateDer<'static> = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![der], key_der)
            .expect("server config");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let address = listener.local_addr().expect("address");
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let response = response.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut raw = Vec::new();
                    let mut chunk = [0_u8; 2048];
                    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut chunk).await {
                            Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        MiniServer {
            address,
            ca_pem: ca.pem().into_bytes(),
            task,
        }
    }

    // ------------------------------------------------------------------------------------
    // Trace capture
    // ------------------------------------------------------------------------------------

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut v) = self.0.lock() {
                v.extend_from_slice(buffer);
            }
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    fn capture() -> &'static Capture {
        static C: OnceLock<Capture> = OnceLock::new();
        C.get_or_init(|| {
            let c = Capture::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(c.clone())
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            c
        })
    }

    fn traces() -> String {
        let bytes = capture().0.lock().map(|t| t.clone()).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    // ====================================================================================
    // Discovery, authentication, TLS
    // ====================================================================================

    #[tokio::test]
    async fn rcc_discovers_the_root_through_host_meta() {
        // exigence: BRIEF-TEST-3
        let host = rnd("host");
        let handle = start(SimRestconfConfig {
            root_path: "/restconf-x".to_owned(),
            initial_data: sim_data(&host, None, &[]),
            ..SimRestconfConfig::default()
        })
        .await;
        let mut client = new_client(&handle).await;
        let root = client.discover_root().await.expect("discovery");
        assert_eq!(root, "/restconf-x");
        assert_eq!(client.root_path(), Some("/restconf-x"));
        read_system(&client).await.expect("read under the root");
        let log = handle.log().await;
        assert!(log.iter().any(|e| e.path.contains("host-meta")), "{log:?}");
        assert!(
            log.iter()
                .any(|e| e.method == "GET" && e.path.starts_with("/restconf-x/data/")),
            "{log:?}"
        );
        handle.stop().await;

        // host-meta unavailable: fall back on /restconf.
        let fallback = start_data(sim_data(&host, None, &[])).await;
        let mut client = new_client(&fallback).await;
        fallback
            .inject(SimulatedFailure::HttpStatus {
                status: 404,
                body: None,
            })
            .await;
        assert_eq!(client.discover_root().await.expect("fallback"), "/restconf");
        fallback.stop().await;
    }

    #[tokio::test]
    async fn rcc_connects_with_basic_auth() {
        // exigence: BRIEF-SEC-1
        let (host, user, password) = (rnd("host"), rnd("user"), rnd("pw"));
        let mut users = BTreeMap::new();
        users.insert(user.clone(), password.clone());
        let handle = start(SimRestconfConfig {
            initial_data: sim_data(&host, None, &[]),
            basic_users: users,
            ..SimRestconfConfig::default()
        })
        .await;

        let mut good = cfg(&handle);
        good.auth = RestconfAuth::Basic {
            user: user.clone(),
            password: Secret::new(password),
        };
        let read = try_read(good).await.expect("authenticated read");
        assert!(same(&read.tree, &tree_of(&host, None, &[])));

        let mut bad = cfg(&handle);
        bad.auth = RestconfAuth::Basic {
            user,
            password: Secret::new(rnd("wrong")),
        };
        assert!(matches!(
            try_read(bad).await,
            Err(RestconfError::AuthenticationDenied { .. })
        ));
        assert!(matches!(
            try_read(cfg(&handle)).await,
            Err(RestconfError::AuthenticationDenied { .. })
        ));
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_connects_with_a_bearer_token() {
        // exigence: BRIEF-SEC-1
        let (host, token) = (rnd("host"), rnd("token"));
        let handle = start(SimRestconfConfig {
            initial_data: sim_data(&host, None, &[]),
            bearer_tokens: vec![token.clone()],
            ..SimRestconfConfig::default()
        })
        .await;

        let mut good = cfg(&handle);
        good.auth = RestconfAuth::Bearer {
            token: Secret::new(token),
        };
        let read = try_read(good).await.expect("authenticated read");
        assert!(same(&read.tree, &tree_of(&host, None, &[])));

        let mut bad = cfg(&handle);
        bad.auth = RestconfAuth::Bearer {
            token: Secret::new(rnd("wrong")),
        };
        assert!(matches!(
            try_read(bad).await,
            Err(RestconfError::AuthenticationDenied { .. })
        ));
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_connects_with_a_client_certificate() {
        // exigence: BRIEF-SEC-1
        let host = rnd("host");
        let key = KeyPair::generate().expect("client key");
        let params =
            CertificateParams::new(vec!["restconf-test-client".to_owned()]).expect("params");
        let identity = params.self_signed(&key).expect("client certificate");
        let identity_cfg = |handle: &SimRestconfHandle| {
            let mut config = cfg(handle);
            config.auth = RestconfAuth::MutualTls;
            config.tls = RestconfTls::CaPem {
                ca_pem: handle.ca_pem().to_vec(),
                client_cert_pem: Some(identity.pem().into_bytes()),
                client_key_pem: Some(Secret::new(key.serialize_pem())),
            };
            config
        };

        // The identity is accepted by the configuration and presented without being required.
        let open = start_data(sim_data(&host, None, &[])).await;
        let read = try_read(identity_cfg(&open)).await.expect("read");
        assert!(same(&read.tree, &tree_of(&host, None, &[])));
        open.stop().await;

        // A server requiring mutual TLS refuses an identity it does not know: typed error,
        // no HTTP request reaches the data.
        let strict = start(SimRestconfConfig {
            initial_data: sim_data(&host, None, &[]),
            require_mtls: true,
            ..SimRestconfConfig::default()
        })
        .await;
        let outcome = try_read(identity_cfg(&strict)).await;
        assert!(
            matches!(
                outcome,
                Err(RestconfError::Network { .. }
                    | RestconfError::InvalidCertificate { .. }
                    | RestconfError::AuthenticationDenied { .. })
            ),
            "{outcome:?}"
        );
        assert!(strict.log().await.is_empty());
        strict.stop().await;
    }

    #[tokio::test]
    async fn rcc_refuses_a_server_certificate_not_signed_by_the_given_ca() {
        // exigence: BRIEF-SEC-1
        let (user, password) = (rnd("user"), rnd("pw"));
        let mut users = BTreeMap::new();
        users.insert(user.clone(), password.clone());
        let server = start(SimRestconfConfig {
            initial_data: sim_data(&rnd("host"), None, &[]),
            basic_users: users,
            ..SimRestconfConfig::default()
        })
        .await;
        let other = start_data(sim_data(&rnd("host"), None, &[])).await;

        let mut config = cfg(&server);
        config.tls = RestconfTls::CaPem {
            ca_pem: other.ca_pem().to_vec(),
            client_cert_pem: None,
            client_key_pem: None,
        };
        config.auth = RestconfAuth::Basic {
            user,
            password: Secret::new(password),
        };
        let outcome = try_read(config).await;
        assert!(
            matches!(outcome, Err(RestconfError::InvalidCertificate { .. })),
            "{outcome:?}"
        );
        // Nothing, credentials included, reached the application layer.
        assert!(server.log().await.is_empty());
        server.stop().await;
        other.stop().await;
    }

    #[tokio::test]
    async fn rcc_accepts_a_pinned_sha256_fingerprint_and_refuses_another() {
        // exigence: NSO-DEVICE-HOSTKEY-01
        let host = rnd("host");
        let handle = start_data(sim_data(&host, None, &[])).await;
        let fingerprint = handle.fingerprint_sha256().to_owned();

        let mut pinned = cfg(&handle);
        pinned.tls = RestconfTls::PinnedSha256 {
            fingerprint_sha256: fingerprint.clone(),
        };
        let read = try_read(pinned).await.expect("pinned connection");
        assert!(same(&read.tree, &tree_of(&host, None, &[])));
        let before = handle.log().await.len();

        let mut flipped = fingerprint;
        let last = flipped.pop().expect("fingerprint is not empty");
        flipped.push(if last == '0' { '1' } else { '0' });
        let mut wrong = cfg(&handle);
        wrong.tls = RestconfTls::PinnedSha256 {
            fingerprint_sha256: flipped,
        };
        let outcome = try_read(wrong).await;
        assert!(
            matches!(outcome, Err(RestconfError::InvalidCertificate { .. })),
            "{outcome:?}"
        );
        assert_eq!(
            handle.log().await.len(),
            before,
            "nothing sent after refusal"
        );
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_never_accepts_any_certificate_by_default() {
        // exigence: BRIEF-SEC-1
        let handle = start_data(sim_data(&rnd("host"), None, &[])).await;
        let empty_tls = [
            RestconfTls::CaPem {
                ca_pem: Vec::new(),
                client_cert_pem: None,
                client_key_pem: None,
            },
            RestconfTls::PinnedSha256 {
                fingerprint_sha256: String::new(),
            },
            RestconfTls::PinnedSha256 {
                fingerprint_sha256: "not-a-fingerprint".to_owned(),
            },
        ];
        for tls in empty_tls {
            let mut config = cfg(&handle);
            config.tls = tls;
            let outcome = try_read(config).await;
            assert!(
                matches!(outcome, Err(RestconfError::InvalidCertificate { .. })),
                "{outcome:?}"
            );
        }
        // Clear text is refused too.
        let mut clear = cfg(&handle);
        clear.base_url = format!("http://localhost:{}", handle.address().port());
        assert!(try_read(clear).await.is_err());
        assert!(handle.log().await.is_empty());
        handle.stop().await;
    }

    // ====================================================================================
    // Reading
    // ====================================================================================

    #[tokio::test]
    async fn rcc_get_config_decodes_json_into_a_data_tree() {
        // exigence: NSO-DEVICE-NEDID-01
        let (host, ntp) = (rnd("host"), rnd("ntp"));
        let users: Users<'_> = &[("alice", Some("admin")), ("bob", Some("viewer"))];
        let handle = start_data(sim_data(&host, Some(&ntp), users)).await;
        let client = new_client(&handle).await;
        let read = read_system(&client).await.expect("read");
        assert!(same(&read.tree, &tree_of(&host, Some(&ntp), users)));
        assert!(read.etag.is_some(), "the ETag of the server is returned");
        handle.stop().await;

        // A member unknown to the schema is not silently dropped.
        let mut data = sim_data(&host, None, &[]);
        data["example-sys:system"]["bogus-leaf"] = json!("x");
        let invalid = start_data(data).await;
        let outcome = read_system(&new_client(&invalid).await).await;
        assert!(
            matches!(outcome, Err(RestconfError::InvalidJson { .. })),
            "{outcome:?}"
        );
        invalid.stop().await;
    }

    #[tokio::test]
    async fn rcc_get_with_content_depth_and_fields_query_parameters() {
        // exigence: BRIEF-TEST-3
        let (host, ntp) = (rnd("host"), rnd("ntp"));
        let handle = start_data(sim_data(&host, Some(&ntp), &[])).await;
        let client = new_client(&handle).await;

        let query = RestconfQuery {
            content: Some(RestconfContentQuery::Config),
            depth: Some(2),
            fields: None,
        };
        client
            .get_config(&ctx(), "example-sys:system", query)
            .await
            .expect("read with content and depth");
        let fields = "hostname;ntp(server-address)";
        let query = RestconfQuery {
            content: None,
            depth: None,
            fields: Some(fields.to_owned()),
        };
        client
            .get_config(&ctx(), "example-sys:system", query)
            .await
            .expect("read with fields");
        let state = client
            .get_state(&ctx(), "example-sys:system-state", RestconfQuery::default())
            .await
            .expect("state read");
        let mut expected = DataTree::new(ctx());
        expected
            .define_text(&p("/example-sys:system-state/uptime"), "4242")
            .expect("uptime");
        assert!(same(&state.tree, &expected));

        let gets: Vec<RestconfLogEntry> = handle
            .log()
            .await
            .into_iter()
            .filter(|e| e.method == "GET" && e.path.contains("/data/"))
            .collect();
        let params: Vec<Vec<(String, String)>> =
            gets.iter().map(|e| query_params(&e.path)).collect();
        assert!(
            params
                .iter()
                .any(|s| has_param(s, "content", "config") && has_param(s, "depth", "2")),
            "{gets:?}"
        );
        assert!(
            params.iter().any(|s| has_param(s, "fields", fields)),
            "{gets:?}"
        );
        assert!(
            params.iter().any(|s| has_param(s, "content", "nonconfig")),
            "{gets:?}"
        );
        assert!(
            gets.iter().all(|e| !e.path.contains(' ')),
            "raw space in a request target: {gets:?}"
        );
        handle.stop().await;
    }

    // ====================================================================================
    // Editing
    // ====================================================================================

    #[tokio::test]
    async fn rcc_edit_creates_with_put_or_post_according_to_the_diff() {
        // exigence: BRIEF-TEST-3
        let (host, ntp, role) = (rnd("host"), rnd("ntp"), rnd("role"));
        let before = tree_of(&host, None, &[]);
        let after = tree_of(&host, Some(&ntp), &[("u1", Some(&role))]);
        let handle = start_data(sim_data(&host, None, &[])).await;
        let client = new_client(&handle).await;

        let changes = difference(&before, &after);
        client
            .apply_diff(&ctx(), &changes, None)
            .await
            .expect("creation");
        let sent = writes(&handle).await;
        assert!(!sent.is_empty());
        assert!(
            sent.iter().all(|e| e.method == "PUT" || e.method == "POST"),
            "{sent:?}"
        );
        let bodies: String = sent.iter().map(|e| e.body.clone()).collect();
        assert!(bodies.contains(&ntp) && bodies.contains(&role), "{sent:?}");
        let read = read_system(&client).await.expect("read back");
        assert!(same(&read.tree, &after));
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_edit_modifies_with_patch_and_deletes_with_delete() {
        // exigence: BRIEF-TEST-3
        let (host, host2, ntp, ntp2) = (rnd("host"), rnd("host"), rnd("ntp"), rnd("ntp"));
        let before = tree_of(&host, Some(&ntp), &[("old", Some("r1"))]);
        let modified = tree_of(&host2, Some(&ntp2), &[("old", Some("r1"))]);
        let removed = tree_of(&host2, Some(&ntp2), &[]);
        let handle = start_data(sim_data(&host, Some(&ntp), &[("old", Some("r1"))])).await;
        let client = new_client(&handle).await;

        client
            .apply_diff(&ctx(), &difference(&before, &modified), None)
            .await
            .expect("modification");
        let sent = writes(&handle).await;
        assert!(!sent.is_empty());
        assert!(sent.iter().all(|e| e.method == "PATCH"), "{sent:?}");
        assert!(
            sent.iter().all(|e| !e.body.contains("yang-patch")),
            "{sent:?}"
        );
        let read = read_system(&client).await.expect("read back");
        assert!(same(&read.tree, &modified));

        client
            .apply_diff(&ctx(), &difference(&modified, &removed), None)
            .await
            .expect("deletion");
        let sent = writes(&handle).await;
        let deletes: Vec<&RestconfLogEntry> =
            sent.iter().filter(|e| e.method == "DELETE").collect();
        assert_eq!(deletes.len(), 1, "{sent:?}");
        assert!(deletes[0].path.contains("old"), "{deletes:?}");
        let read = read_system(&client).await.expect("read back");
        assert!(same(&read.tree, &removed));
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_edit_uses_yang_patch_for_atomic_multi_edit_when_supported() {
        // exigence: NSO-TXN-ATOMIQUE-01
        let (host, host2, ntp2) = (rnd("host"), rnd("host"), rnd("ntp"));
        let before = tree_of(&host, None, &[("old", Some("r1"))]);
        let after = tree_of(&host2, Some(&ntp2), &[("new", Some("r2"))]);
        let data = with_options(
            sim_data(&host, None, &[("old", Some("r1"))]),
            &json!({ "yang-patch": true }),
        );
        let handle = start_data(data).await;
        let client = new_client(&handle).await;

        client
            .apply_diff(&ctx(), &difference(&before, &after), None)
            .await
            .expect("atomic edit");
        let sent = writes(&handle).await;
        assert_eq!(
            sent.len(),
            1,
            "one single request for the whole diff: {sent:?}"
        );
        assert_eq!(sent[0].method, "PATCH");
        assert!(sent[0].body.contains("yang-patch"), "{sent:?}");
        let read = read_system(&client).await.expect("read back");
        assert!(same(&read.tree, &after));
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_edit_sends_if_match_and_a_412_is_a_conflict_error() {
        // exigence: NSO-TXN-ATOMIQUE-02
        let (host, host2, intruder, mine) = (rnd("host"), rnd("host"), rnd("host"), rnd("host"));
        let before = tree_of(&host, None, &[]);
        let after = tree_of(&host2, None, &[]);
        let handle = start_data(sim_data(&host, None, &[])).await;
        let client = new_client(&handle).await;
        let etag = read_system(&client)
            .await
            .expect("read")
            .etag
            .expect("ETag");

        // Somebody else changes the device behind our back.
        handle
            .change_out_of_band(sim_data(&intruder, None, &[]))
            .await
            .expect("out of band change");
        let outcome = client
            .apply_diff(&ctx(), &difference(&before, &after), Some(&etag))
            .await;
        match outcome {
            Err(RestconfError::DeviceConflict { expected_etag, .. }) => {
                assert_eq!(expected_etag.as_deref(), Some(etag.as_str()));
            }
            other => panic!("conflict expected, got {other:?}"),
        }
        let read = read_system(&client).await.expect("read back");
        assert!(same(&read.tree, &tree_of(&intruder, None, &[])), "no write");

        // With the fresh ETag the same kind of edit goes through.
        let fresh = read.etag.clone().expect("fresh ETag");
        let next = tree_of(&mine, None, &[]);
        client
            .apply_diff(&ctx(), &difference(&read.tree, &next), Some(&fresh))
            .await
            .expect("edit with the current ETag");
        let read = read_system(&client).await.expect("read back");
        assert!(same(&read.tree, &next));
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_edit_order_creates_parents_first_and_deletes_children_first() {
        // exigence: BRIEF-SIG-1
        let (host, ntp) = (rnd("host"), rnd("ntp"));
        let (fresh_role, kept_role) = (rnd("role"), rnd("role"));
        let before_users: Users<'_> = &[("keep", None), ("old", Some("r1")), ("mid", Some("r2"))];
        let after_users: Users<'_> = &[
            ("keep", Some(&kept_role)),
            ("mid", None),
            ("new", Some(&fresh_role)),
        ];
        let before = tree_of(&host, None, before_users);
        let after = tree_of(&host, Some(&ntp), after_users);
        let changes = difference(&before, &after);
        let mut reversed = changes.changes().to_vec();
        reversed.reverse();
        let reversed =
            Difference::from_changes(ctx(), reversed).expect("same changes, other order");

        let mut journals: Vec<Vec<Sent>> = Vec::new();
        for diff_to_apply in [&changes, &reversed] {
            let handle = start_data(sim_data(&host, None, before_users)).await;
            let client = new_client(&handle).await;
            client
                .apply_diff(&ctx(), diff_to_apply, None)
                .await
                .expect("ordered edit");
            let sent = writes(&handle).await;
            let read = read_system(&client).await.expect("read back");
            assert!(same(&read.tree, &after));
            journals.push(
                sent.iter()
                    .map(|e| (e.method.clone(), e.path.clone(), e.body.clone()))
                    .collect(),
            );
            handle.stop().await;
        }
        assert_eq!(
            journals[0], journals[1],
            "the order does not depend on the order of the diff"
        );

        let sent = &journals[0];
        let at = |pred: &dyn Fn(&Sent) -> bool| sent.iter().position(pred);
        let deep_delete = at(&|e| e.0 == "DELETE" && e.1.contains("mid")).expect("child delete");
        let shallow_delete = at(&|e| e.0 == "DELETE" && e.1.contains("old")).expect("entry delete");
        assert!(
            deep_delete < shallow_delete,
            "children are deleted first: {sent:?}"
        );
        let parent_create = at(&|e| e.0 != "DELETE" && (e.1.contains("ntp") || e.2.contains(&ntp)))
            .expect("container create");
        let deep_create =
            at(&|e| e.0 != "DELETE" && e.2.contains(&kept_role)).expect("leaf create");
        assert!(
            parent_create < deep_create,
            "parents are created first: {sent:?}"
        );
    }

    // ====================================================================================
    // Operations, YANG library
    // ====================================================================================

    #[tokio::test]
    async fn rcc_invoke_rpc_returns_the_decoded_output() {
        // exigence: NSO-DEVICE-ACTION-03
        let status = rnd("status");
        let data = with_member(
            sim_data(&rnd("host"), None, &[]),
            "nos-sim:rpcs",
            json!({
                "example-sys:reboot": { "example-sys:output": { "status": status } },
                "example-sys:ping": null
            }),
        );
        let handle = start_data(data).await;
        let client = new_client(&handle).await;

        let input = json!({ "example-sys:input": { "delay": 5 } }).to_string();
        let output = client
            .invoke_rpc("example-sys:reboot", Some(&input))
            .await
            .expect("rpc with output")
            .expect("an output body");
        let value: Value = serde_json::from_str(&output).expect("JSON output");
        assert_eq!(value["example-sys:output"]["status"], json!(status));

        let none = client
            .invoke_rpc("example-sys:ping", None)
            .await
            .expect("rpc without output");
        assert!(none.is_none());

        let outcome = client.invoke_rpc("example-sys:unknown", Some(&input)).await;
        assert!(
            matches!(
                outcome,
                Err(RestconfError::HttpStatus { status: 404, .. }
                    | RestconfError::RestconfErrors { status: 404, .. })
            ),
            "{outcome:?}"
        );
        let posts: Vec<RestconfLogEntry> = handle
            .log()
            .await
            .into_iter()
            .filter(|e| e.method == "POST")
            .collect();
        assert!(
            posts
                .iter()
                .any(|e| e.path.ends_with("/operations/example-sys:reboot")),
            "{posts:?}"
        );
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_yang_library_is_read_to_list_the_server_modules() {
        // exigence: NSO-DEVICE-CONNECT-12
        let (m1, m2) = (rnd("module-a"), rnd("module-b"));
        let data = with_member(
            sim_data(&rnd("host"), None, &[]),
            "nos-sim:modules",
            json!([m1, m2]),
        );
        let handle = start_data(data).await;
        let client = new_client(&handle).await;
        let modules = client.yang_library().await.expect("YANG library");
        let names: Vec<&str> = modules.iter().map(|m| m.name.as_str()).collect();
        assert!(names.contains(&m1.as_str()), "{names:?}");
        assert!(names.contains(&m2.as_str()), "{names:?}");
        assert!(names.contains(&"ietf-yang-library"), "{names:?}");
        handle.stop().await;
    }

    // ====================================================================================
    // Errors, limits, secrets
    // ====================================================================================

    #[tokio::test]
    async fn rcc_error_body_becomes_a_typed_error_with_sanitized_text() {
        // exigence: BRIEF-SEC-1
        let handle = start_data(sim_data(&rnd("host"), None, &[])).await;
        let client = new_client(&handle).await;
        read_system(&client).await.expect("warm-up");

        let message = format!("bad value\u{1b}[31m\u{7}\r\n{}", "x".repeat(5000));
        let body = json!({ "ietf-restconf:errors": { "error": [{
            "error-type": "application",
            "error-tag": "invalid-value",
            "error-path": "/example-sys:system/hostname",
            "error-message": message
        }]}})
        .to_string();
        handle
            .inject(SimulatedFailure::HttpStatus {
                status: 400,
                body: Some(body),
            })
            .await;
        match read_system(&client).await {
            Err(RestconfError::RestconfErrors {
                status,
                tag,
                message,
                path,
            }) => {
                assert_eq!(status, 400);
                assert_eq!(tag, "invalid-value");
                assert_eq!(path.as_deref(), Some("/example-sys:system/hostname"));
                assert!(message.contains("bad value"), "{message}");
                assert!(!message.chars().any(char::is_control), "{message:?}");
                assert!(
                    message.chars().count() <= 1024,
                    "{} chars",
                    message.chars().count()
                );
            }
            other => panic!("typed RESTCONF error expected, got {other:?}"),
        }
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_http_statuses_map_to_typed_errors() {
        // exigence: NSO-DEVICE-CONNECT-13
        let handle = start_data(sim_data(&rnd("host"), None, &[])).await;
        let client = new_client(&handle).await;
        read_system(&client).await.expect("warm-up");

        for status in [401_u16, 403, 404, 409, 412, 500, 503] {
            handle
                .inject(SimulatedFailure::HttpStatus { status, body: None })
                .await;
            let outcome = read_system(&client).await;
            match (status, &outcome) {
                (401 | 403, Err(RestconfError::AuthenticationDenied { .. }))
                | (412, Err(RestconfError::DeviceConflict { .. })) => {}
                (404 | 409 | 500 | 503, Err(RestconfError::HttpStatus { status: got, .. }))
                    if *got == status => {}
                _ => panic!("status {status}: unexpected outcome {outcome:?}"),
            }
        }
        handle.inject(SimulatedFailure::ConnectionCut).await;
        let outcome = read_system(&client).await;
        assert!(
            matches!(outcome, Err(RestconfError::Network { .. })),
            "{outcome:?}"
        );
        handle.inject(SimulatedFailure::InvalidJson).await;
        let outcome = read_system(&client).await;
        assert!(
            matches!(outcome, Err(RestconfError::InvalidJson { .. })),
            "{outcome:?}"
        );
        // The client stays usable after those failures.
        read_system(&client).await.expect("still usable");
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcc_redirect_to_another_host_is_refused() {
        // exigence: BRIEF-SEC-1
        let target = start_data(sim_data(&rnd("host"), None, &[])).await;
        let port = target.address().port();
        let locations = [
            (
                302_u16,
                format!("https://127.0.0.1:{port}/restconf/data/example-sys:system"),
            ),
            (
                307,
                format!("http://localhost:{port}/restconf/data/example-sys:system"),
            ),
        ];
        for (status, location) in locations {
            let response = format!(
                "HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let mini = mini_server(response).await;
            let config = RestconfConfig {
                device: "device-under-test".to_owned(),
                base_url: format!("https://localhost:{}", mini.address.port()),
                tls: RestconfTls::CaPem {
                    ca_pem: mini.ca_pem.clone(),
                    client_cert_pem: None,
                    client_key_pem: None,
                },
                auth: RestconfAuth::None,
                timeout: WAIT,
                max_body_bytes: RESTCONF_MAX_BODY_BYTES,
            };
            match try_read(config).await {
                Err(RestconfError::RedirectRefused {
                    status: got,
                    target: shown,
                }) => {
                    assert_eq!(got, status);
                    assert!(!shown.chars().any(char::is_control), "{shown:?}");
                }
                other => panic!("redirect {status} must be refused, got {other:?}"),
            }
        }
        assert!(target.log().await.is_empty(), "the redirect was followed");
        target.stop().await;
    }

    #[tokio::test]
    async fn rcc_response_size_limit_is_enforced_before_allocating() {
        // exigence: BRIEF-SEC-1
        let big = "A".repeat(2 * 1024 * 1024);
        let handle = start_data(sim_data(&big, None, &[])).await;
        let mut config = cfg(&handle);
        config.max_body_bytes = 4096;
        let outcome = try_read(config).await;
        assert!(
            matches!(outcome, Err(RestconfError::MessageTooBig { limit: 4096 })),
            "{outcome:?}"
        );
        handle.stop().await;

        // Under the limit the same configuration reads normally.
        let host = rnd("host");
        let small = start_data(sim_data(&host, None, &[])).await;
        let mut config = cfg(&small);
        config.max_body_bytes = 4096;
        let read = try_read(config).await.expect("small response");
        assert!(same(&read.tree, &tree_of(&host, None, &[])));
        small.stop().await;
    }

    #[tokio::test]
    async fn rcc_connect_and_response_timeouts_are_typed() {
        // exigence: NSO-DEVICE-CONNECT-07
        // Response timeout: the server answers too late.
        let handle = start_data(sim_data(&rnd("host"), None, &[])).await;
        let mut config = cfg(&handle);
        config.timeout = Duration::from_millis(500);
        let client = RestconfClient::connect(config).await.expect("client");
        read_system(&client).await.expect("warm-up");
        handle
            .inject(SimulatedFailure::Delay {
                duration: Duration::from_secs(3),
            })
            .await;
        match read_system(&client).await {
            Err(RestconfError::TimeoutExceeded { duration, .. }) => {
                assert_eq!(duration, Duration::from_millis(500));
            }
            other => panic!("timeout expected, got {other:?}"),
        }
        handle.stop().await;

        // Connection timeout: the peer accepts the TCP connection and never answers the handshake.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        let other = start_data(sim_data(&rnd("host"), None, &[])).await;
        let mut config = cfg(&other);
        config.base_url = format!("https://127.0.0.1:{port}");
        config.timeout = Duration::from_millis(500);
        let outcome = try_read(config).await;
        assert!(
            matches!(
                outcome,
                Err(RestconfError::TimeoutExceeded { duration, .. })
                    if duration == Duration::from_millis(500)
            ),
            "{outcome:?}"
        );
        holder.abort();
        other.stop().await;
    }

    #[tokio::test]
    async fn rcc_secrets_never_appear_in_debug_errors_or_logs() {
        // exigence: BRIEF-SEC-5
        let _ = capture();
        let (host, user, password, token) = (rnd("host"), rnd("user"), rnd("pw"), rnd("token"));
        let (wrong_password, wrong_token, key_pem) =
            (rnd("wrongpw"), rnd("wrongtok"), rnd("keypem"));
        let mut users = BTreeMap::new();
        users.insert(user.clone(), password.clone());
        let handle = start(SimRestconfConfig {
            initial_data: sim_data(&host, None, &[]),
            basic_users: users,
            bearer_tokens: vec![token.clone()],
            ..SimRestconfConfig::default()
        })
        .await;

        let mut seen = String::new();
        let auths = [
            RestconfAuth::Basic {
                user: user.clone(),
                password: Secret::new(password.clone()),
            },
            RestconfAuth::Basic {
                user: user.clone(),
                password: Secret::new(wrong_password.clone()),
            },
            RestconfAuth::Bearer {
                token: Secret::new(token.clone()),
            },
            RestconfAuth::Bearer {
                token: Secret::new(wrong_token.clone()),
            },
        ];
        for auth in auths {
            let mut config = cfg(&handle);
            config.auth = auth;
            config.tls = RestconfTls::CaPem {
                ca_pem: handle.ca_pem().to_vec(),
                client_cert_pem: None,
                client_key_pem: Some(Secret::new(key_pem.clone())),
            };
            seen.push_str(&format!("{config:?}\n"));
            match RestconfClient::connect(config).await {
                Ok(client) => {
                    seen.push_str(&format!("{client:?}\n"));
                    if let Err(e) = read_system(&client).await {
                        let converted = e.clone().into_connection("device");
                        seen.push_str(&format!("{e} | {e:?} | {converted} | {converted:?}\n"));
                    }
                }
                Err(e) => seen.push_str(&format!("{e} | {e:?}\n")),
            }
        }
        assert!(
            seen.contains("device-under-test"),
            "the debug output was collected"
        );
        seen.push_str(&traces());

        let lowered = seen.to_ascii_lowercase();
        let leaks = [
            password.clone(),
            token,
            wrong_password.clone(),
            wrong_token,
            key_pem,
            b64(format!("{user}:{password}").as_bytes()),
            b64(format!("{user}:{wrong_password}").as_bytes()),
        ];
        for secret in leaks {
            assert!(!seen.contains(&secret), "a secret leaked: {secret}");
        }
        assert!(
            !lowered.contains("authorization"),
            "authorization header leaked"
        );
        assert!(!lowered.contains("bearer "), "bearer scheme leaked");
        assert!(!lowered.contains("basic "), "basic scheme leaked");
        handle.stop().await;
    }

    // ====================================================================================
    // Events, RFC 7951
    // ====================================================================================

    #[tokio::test]
    async fn rcc_event_stream_subscription_yields_notifications_and_ends_on_close() {
        // exigence: NSO-DEVICE-NOTIF-01
        let events: Vec<Value> = (1..=3)
            .map(|seq| json!({ "example-sys:link-event": { "seq": seq, "interface": "eth0" } }))
            .collect();
        let data = with_member(
            sim_data(&rnd("host"), None, &[]),
            "nos-sim:notifications",
            Value::Array(events),
        );
        let handle = start_data(data).await;
        let client = new_client(&handle).await;
        let mut receiver = client
            .subscribe_events("/streams/NETCONF/JSON")
            .await
            .expect("subscription");

        for expected in 1..=3_i64 {
            let event = tokio::time::timeout(WAIT, receiver.recv())
                .await
                .expect("an event in time")
                .expect("the stream is open")
                .expect("a well-formed event");
            let value: Value = serde_json::from_str(&event.data).expect("JSON payload");
            assert_eq!(find_seq(&value), Some(expected), "{}", event.data);
        }

        handle.stop().await;
        let ended =
            tokio::time::timeout(WAIT, async { while receiver.recv().await.is_some() {} }).await;
        assert!(ended.is_ok(), "the receiver ends once the server is gone");
    }

    #[tokio::test]
    async fn rcc_int64_and_unicode_values_round_trip_per_rfc7951() {
        // exigence: BRIEF-TEST-3
        let unicode_a = "名前-héllo-\u{1f642}-\u{200d}-ß";
        let unicode_b = "ключ-\u{1f9ea}-Ünï";
        let mut data = sim_data(unicode_a, None, &[]);
        data["example-sys:system"]["counter"] = json!("18446744073709551615");
        data["example-sys:system"]["delta"] = json!("-9223372036854775808");
        let handle = start_data(data).await;
        let client = new_client(&handle).await;

        let read = read_system(&client).await.expect("read");
        let mut before = tree_of(unicode_a, None, &[]);
        before
            .define_text(&p("/example-sys:system/counter"), "18446744073709551615")
            .expect("counter");
        before
            .define_text(&p("/example-sys:system/delta"), "-9223372036854775808")
            .expect("delta");
        assert!(same(&read.tree, &before), "exact values after decoding");

        let mut after = tree_of(unicode_b, None, &[]);
        after
            .define_text(&p("/example-sys:system/counter"), "18446744073709551614")
            .expect("counter");
        after
            .define_text(&p("/example-sys:system/delta"), "9223372036854775807")
            .expect("delta");
        client
            .apply_diff(&ctx(), &difference(&read.tree, &after), None)
            .await
            .expect("edit");
        let sent = writes(&handle).await;
        let mut strings = Vec::new();
        for entry in &sent {
            let body: Value = serde_json::from_str(&entry.body).expect("JSON body");
            strings_of(&body, &mut strings);
        }
        for expected in ["18446744073709551614", "9223372036854775807", unicode_b] {
            assert!(
                strings.iter().any(|s| s == expected),
                "{expected} must be sent as a JSON string: {strings:?}"
            );
        }
        let back = read_system(&client).await.expect("read back");
        assert!(
            same(&back.tree, &after),
            "exact values after the round trip"
        );
        handle.stop().await;
    }
}
