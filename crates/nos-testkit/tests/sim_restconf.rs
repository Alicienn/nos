//! Locked acceptance tests (WP1119T): in-memory TLS RESTCONF simulator of the testkit
//! (`nos_testkit::sim_restconf`), RFC 8040 and RFC 8072.
//!
//! The HTTP/TLS client of this file is written here (raw HTTP/1.1 over `tokio-rustls`), so the
//! tests borrow nothing from `nos-connect`. Everything runs on the loopback interface. Every
//! credential and identifier is drawn at random at run time.
//!
//! The skeleton configuration (`SimRestconfConfig`) has no field for RPC scripts, notifications,
//! the module list, YANG-patch or the body size limit. Those are given to the simulator as
//! reserved top-level members of `initial_data` (see the report, section "Choices"):
//!
//! - `nos-sim:options`: `{ "yang-patch": bool, "max-body-bytes": number, "nonconfig": [names] }`
//!   where `nonconfig` lists the top-level nodes that are state data (`content=nonconfig`);
//! - `nos-sim:rpcs`: `{ "<module>:<rpc>": <full output body or null> }`;
//! - `nos-sim:notifications`: array of JSON notifications, delivered in order on the stream;
//! - `nos-sim:modules`: array of module names listed by `ietf-yang-library`.
//!
//! The reserved members are never part of the data served under `/restconf/data`.
//! The server certificate must be valid for the name `localhost` (and the loopback address).

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use nos_testkit::sim_restconf::{
        SimRestconf, SimRestconfConfig, SimRestconfHandle, SimulatedFailure,
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::client::TlsStream;

    const YANG_DATA: &str = "application/yang-data+json";
    const YANG_PATCH: &str = "application/yang-patch+json";
    const IO_TIMEOUT: Duration = Duration::from_secs(10);

    // ------------------------------------------------------------------------------------
    // Random identifiers and small encoders
    // ------------------------------------------------------------------------------------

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

    fn basic(user: &str, password: &str) -> String {
        format!("Basic {}", b64(format!("{user}:{password}").as_bytes()))
    }

    // ------------------------------------------------------------------------------------
    // HTTP/1.1 over TLS client
    // ------------------------------------------------------------------------------------

    #[derive(Debug)]
    struct Resp {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Resp {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }

        fn json(&self) -> Value {
            serde_json::from_slice(&self.body)
                .unwrap_or_else(|e| panic!("body is not JSON ({e}): {}", self.text()))
        }
    }

    fn connector(ca_pem: &[u8]) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            roots.add(cert.unwrap()).unwrap();
        }
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    }

    async fn connect(handle: &SimRestconfHandle) -> Result<TlsStream<TcpStream>, String> {
        let tcp = TcpStream::connect(handle.address())
            .await
            .map_err(|e| format!("tcp: {e}"))?;
        let name = ServerName::try_from("localhost").unwrap();
        tokio::time::timeout(IO_TIMEOUT, connector(handle.ca_pem()).connect(name, tcp))
            .await
            .map_err(|_| "tls timeout".to_owned())?
            .map_err(|e| format!("tls: {e}"))
    }

    fn build_request(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut head =
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept"))
        {
            head.push_str(&format!("Accept: {YANG_DATA}\r\n"));
        }
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = body {
            head.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        if let Some(b) = body {
            out.extend_from_slice(b);
        }
        out
    }

    fn dechunk(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut pos = 0;
        while let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&raw[pos..pos + rel]).into_owned();
            let Ok(size) = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            else {
                break;
            };
            let start = pos + rel + 2;
            if size == 0 || raw.len() < start + size {
                break;
            }
            out.extend_from_slice(&raw[start..start + size]);
            pos = start + size + 2;
            if pos > raw.len() {
                break;
            }
        }
        out
    }

    type Head = (u16, Vec<(String, String)>, usize);

    fn parse_head(raw: &[u8]) -> Option<Head> {
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&raw[..end]).into_owned();
        let mut lines = head.split("\r\n");
        let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            .collect();
        Some((status, headers, end + 4))
    }

    fn is_chunked(headers: &[(String, String)]) -> bool {
        headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    }

    async fn send_on(
        mut tls: TlsStream<TcpStream>,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Resp, String> {
        let request = build_request(method, path, headers, body);
        // The server may answer and close before reading a large body: ignore write errors.
        let _ = tls.write_all(&request).await;
        let _ = tls.flush().await;
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match tokio::time::timeout(IO_TIMEOUT, tls.read(&mut chunk)).await {
                Ok(Ok(0) | Err(_)) => break,
                Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
                Err(_) => return Err("read timeout".to_owned()),
            }
        }
        let (status, headers, offset) = parse_head(&raw).ok_or("no HTTP response")?;
        let rest = &raw[offset..];
        let body = if is_chunked(&headers) {
            dechunk(rest)
        } else {
            rest.to_vec()
        };
        Ok(Resp {
            status,
            headers,
            body,
        })
    }

    async fn try_send(
        handle: &SimRestconfHandle,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Resp, String> {
        let tls = connect(handle).await?;
        send_on(tls, method, path, headers, body).await
    }

    async fn send(
        handle: &SimRestconfHandle,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Resp {
        try_send(handle, method, path, headers, body).await.unwrap()
    }

    async fn get(handle: &SimRestconfHandle, path: &str) -> Resp {
        send(handle, "GET", path, &[], None).await
    }

    async fn put(handle: &SimRestconfHandle, path: &str, body: &Value) -> Resp {
        let bytes = serde_json::to_vec(body).unwrap();
        send(
            handle,
            "PUT",
            path,
            &[("Content-Type", YANG_DATA)],
            Some(&bytes),
        )
        .await
    }

    // ------------------------------------------------------------------------------------
    // Data set and configuration
    // ------------------------------------------------------------------------------------

    struct Fixture {
        host: String,
        ntp: String,
    }

    fn fixture() -> Fixture {
        Fixture {
            host: rnd("host"),
            ntp: rnd("ntp"),
        }
    }

    fn data_tree(fx: &Fixture) -> Value {
        json!({
            "example-sys:system": {
                "hostname": fx.host,
                "ntp": { "server-address": fx.ntp }
            },
            "example-sys:system-state": { "uptime": 4242 },
            "nos-sim:options": { "nonconfig": ["example-sys:system-state"] }
        })
    }

    fn config_with(data: Value) -> SimRestconfConfig {
        SimRestconfConfig {
            initial_data: data,
            ..SimRestconfConfig::default()
        }
    }

    async fn start(config: SimRestconfConfig) -> SimRestconfHandle {
        SimRestconf::start(config).await.unwrap()
    }

    fn with_member(mut data: Value, key: &str, value: Value) -> Value {
        data.as_object_mut().unwrap().insert(key.to_owned(), value);
        data
    }

    fn with_options(data: Value, options: Value) -> Value {
        with_member(data, "nos-sim:options", options)
    }

    /// The single member of a resource body, whatever its module prefix.
    fn only_member(body: &Value) -> (&str, &Value) {
        let map = body.as_object().unwrap();
        assert_eq!(map.len(), 1, "one member expected in {body}");
        let (k, v) = map.iter().next().unwrap();
        (k.as_str(), v)
    }

    fn local(name: &str) -> &str {
        name.rsplit(':').next().unwrap_or(name)
    }

    fn assert_errors(resp: &Resp, status: u16) {
        assert_eq!(resp.status, status, "body: {}", resp.text());
        let body = resp.json();
        let errors = body
            .get("ietf-restconf:errors")
            .unwrap_or_else(|| panic!("no ietf-restconf:errors in {body}"));
        let list = errors["error"].as_array().unwrap();
        assert!(!list.is_empty());
        for e in list {
            assert!(e["error-type"].is_string(), "error-type missing in {e}");
            assert!(e["error-tag"].is_string(), "error-tag missing in {e}");
        }
    }

    fn find_key(value: &Value, key: &str) -> Option<i64> {
        match value {
            Value::Object(map) => map
                .get(key)
                .and_then(Value::as_i64)
                .or_else(|| map.values().find_map(|v| find_key(v, key))),
            Value::Array(items) => items.iter().find_map(|v| find_key(v, key)),
            _ => None,
        }
    }

    // ------------------------------------------------------------------------------------
    // Transport and authentication
    // ------------------------------------------------------------------------------------

    #[tokio::test]
    async fn rcs_serves_tls_with_a_generated_certificate_and_exposes_its_ca() {
        // exigence: BRIEF-TEST-4
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        assert!(handle.address().ip().is_loopback());
        assert_ne!(handle.address().port(), 0);
        let pem = String::from_utf8(handle.ca_pem().to_vec()).unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE"), "{pem}");
        let fingerprint = handle.fingerprint_sha256();
        assert_eq!(fingerprint.len(), 64, "{fingerprint}");
        assert!(fingerprint.bytes().all(|b| b.is_ascii_hexdigit()));

        let resp = get(&handle, "/restconf/data/example-sys:system/hostname").await;
        assert_eq!(resp.status, 200, "{}", resp.text());

        // A client that does not trust the generated authority cannot connect.
        let empty = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let tcp = TcpStream::connect(handle.address()).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let untrusted = TlsConnector::from(Arc::new(empty)).connect(name, tcp).await;
        assert!(untrusted.is_err(), "handshake must fail without the CA");

        // Clear text HTTP is not served.
        let mut plain = TcpStream::connect(handle.address()).await.unwrap();
        let _ = plain
            .write_all(
                b"GET /restconf/data HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(IO_TIMEOUT, plain.read_to_end(&mut buf)).await;
        assert!(
            !buf.starts_with(b"HTTP/"),
            "clear text answered over TLS port"
        );
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_basic_auth_is_required_and_a_wrong_password_gives_401() {
        // exigence: BRIEF-SEC-1
        let fx = fixture();
        let (user, password) = (rnd("user"), rnd("pw"));
        let mut config = config_with(data_tree(&fx));
        config.basic_users.insert(user.clone(), password.clone());
        let handle = start(config).await;
        let path = "/restconf/data/example-sys:system/hostname";

        let anonymous = get(&handle, path).await;
        assert_eq!(anonymous.status, 401);
        assert!(
            anonymous
                .header("www-authenticate")
                .unwrap()
                .contains("Basic")
        );

        let wrong = basic(&user, &rnd("wrong"));
        let resp = send(&handle, "GET", path, &[("Authorization", &wrong)], None).await;
        assert_eq!(resp.status, 401);
        assert!(resp.header("www-authenticate").unwrap().contains("Basic"));

        let other = basic(&rnd("other"), &password);
        let resp = send(&handle, "GET", path, &[("Authorization", &other)], None).await;
        assert_eq!(resp.status, 401);

        let good = basic(&user, &password);
        let resp = send(&handle, "GET", path, &[("Authorization", &good)], None).await;
        assert_eq!(resp.status, 200, "{}", resp.text());
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_bearer_token_auth() {
        // exigence: BRIEF-SEC-1
        let fx = fixture();
        let token = rnd("token");
        let mut config = config_with(data_tree(&fx));
        config.bearer_tokens.push(token.clone());
        let handle = start(config).await;
        let path = "/restconf/data/example-sys:system/hostname";

        let anonymous = get(&handle, path).await;
        assert_eq!(anonymous.status, 401);
        assert!(
            anonymous
                .header("www-authenticate")
                .unwrap()
                .contains("Bearer")
        );

        let bad = format!("Bearer {}", rnd("bad"));
        let resp = send(&handle, "GET", path, &[("Authorization", &bad)], None).await;
        assert_eq!(resp.status, 401);

        let good = format!("Bearer {token}");
        let resp = send(&handle, "GET", path, &[("Authorization", &good)], None).await;
        assert_eq!(resp.status, 200, "{}", resp.text());
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_client_certificate_is_required_when_configured() {
        // exigence: BRIEF-SEC-1
        let fx = fixture();
        let mut config = config_with(data_tree(&fx));
        config.require_mtls = true;
        let handle = start(config).await;
        // With TLS 1.3 the handshake can finish on the client side before the server rejects
        // the missing certificate: either the connection fails or no HTTP answer comes back.
        let outcome = try_send(&handle, "GET", "/restconf/data", &[], None).await;
        assert!(
            outcome.is_err(),
            "answered without client certificate: {outcome:?}"
        );
        handle.stop().await;
    }

    // ------------------------------------------------------------------------------------
    // Discovery and reads
    // ------------------------------------------------------------------------------------

    #[tokio::test]
    async fn rcs_host_meta_discovery_gives_the_restconf_root() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let resp = send(
            &handle,
            "GET",
            "/.well-known/host-meta",
            &[("Accept", "application/xrd+xml")],
            None,
        )
        .await;
        assert_eq!(resp.status, 200, "{}", resp.text());
        assert!(resp.header("content-type").unwrap().contains("xrd+xml"));
        let text = resp.text().replace('"', "'");
        assert!(text.contains("rel='restconf'"), "{text}");
        assert!(text.contains("href='/restconf'"), "{text}");
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_get_data_returns_rfc7951_json_for_a_resource() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;

        let leaf = get(&handle, "/restconf/data/example-sys:system/hostname").await;
        assert_eq!(leaf.status, 200, "{}", leaf.text());
        assert!(leaf.header("content-type").unwrap().starts_with(YANG_DATA));
        let body = leaf.json();
        let (name, value) = only_member(&body);
        assert_eq!(local(name), "hostname");
        assert_eq!(value, &json!(fx.host));

        let container = get(&handle, "/restconf/data/example-sys:system").await;
        assert_eq!(container.status, 200);
        let body = container.json();
        let (name, value) = only_member(&body);
        assert_eq!(name, "example-sys:system");
        assert_eq!(value["hostname"], json!(fx.host));
        assert_eq!(value["ntp"]["server-address"], json!(fx.ntp));

        // The reserved members of the configuration are not data.
        let root = get(&handle, "/restconf/data").await;
        assert_eq!(root.status, 200);
        assert!(!root.text().contains("nos-sim:"), "{}", root.text());
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_missing_resource_gives_404_with_an_ietf_restconf_errors_body() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let resp = get(&handle, "/restconf/data/example-sys:system/no-such-leaf").await;
        assert_errors(&resp, 404);
        assert!(resp.header("content-type").unwrap().starts_with(YANG_DATA));
        let body = resp.json();
        let tag = body["ietf-restconf:errors"]["error"][0]["error-tag"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            ["invalid-value", "data-missing"].contains(&tag.as_str()),
            "{tag}"
        );

        let resp = get(&handle, "/restconf/data/example-other:absent").await;
        assert_errors(&resp, 404);
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_content_config_and_nonconfig_filters_and_depth() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;

        let all = get(&handle, "/restconf/data").await.text();
        assert!(all.contains("example-sys:system\"") && all.contains("example-sys:system-state"));

        let config = get(&handle, "/restconf/data?content=config").await;
        assert_eq!(config.status, 200, "{}", config.text());
        let text = config.text();
        assert!(text.contains(&fx.host), "{text}");
        assert!(!text.contains("uptime"), "{text}");

        let state = get(&handle, "/restconf/data?content=nonconfig").await;
        assert_eq!(state.status, 200, "{}", state.text());
        let text = state.text();
        assert!(text.contains("uptime"), "{text}");
        assert!(!text.contains(&fx.host), "{text}");

        let shallow = get(&handle, "/restconf/data/example-sys:system?depth=1").await;
        assert_eq!(shallow.status, 200, "{}", shallow.text());
        assert!(!shallow.text().contains(&fx.ntp), "{}", shallow.text());
        let deep = get(&handle, "/restconf/data/example-sys:system?depth=unbounded").await;
        assert_eq!(deep.status, 200);
        assert!(deep.text().contains(&fx.ntp));

        let fields = get(&handle, "/restconf/data/example-sys:system?fields=hostname").await;
        assert_eq!(fields.status, 200, "{}", fields.text());
        let text = fields.text();
        assert!(text.contains(&fx.host), "{text}");
        assert!(!text.contains(&fx.ntp), "{text}");

        let invalid = get(&handle, "/restconf/data?content=bogus").await;
        assert_errors(&invalid, 400);
        handle.stop().await;
    }

    // ------------------------------------------------------------------------------------
    // Writes
    // ------------------------------------------------------------------------------------

    #[tokio::test]
    async fn rcs_put_creates_with_201_and_replaces_with_204() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let path = "/restconf/data/example-sys:system/location";
        let (first, second) = (rnd("rack"), rnd("rack"));

        let created = put(&handle, path, &json!({ "example-sys:location": first })).await;
        assert_eq!(created.status, 201, "{}", created.text());
        let read = get(&handle, path).await.json();
        assert_eq!(only_member(&read).1, &json!(first));

        let replaced = put(&handle, path, &json!({ "example-sys:location": second })).await;
        assert_eq!(replaced.status, 204, "{}", replaced.text());
        assert!(replaced.body.is_empty());
        let read = get(&handle, path).await.json();
        assert_eq!(only_member(&read).1, &json!(second));

        // The body must name the target resource.
        let mismatch = put(&handle, path, &json!({ "example-sys:other": "x" })).await;
        assert_errors(&mismatch, 400);
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_post_creates_a_child_and_returns_the_location_header() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let banner = rnd("banner");
        let body = serde_json::to_vec(&json!({ "example-sys:banner": banner })).unwrap();

        let created = send(
            &handle,
            "POST",
            "/restconf/data/example-sys:system",
            &[("Content-Type", YANG_DATA)],
            Some(&body),
        )
        .await;
        assert_eq!(created.status, 201, "{}", created.text());
        let location = created.header("location").unwrap();
        assert!(
            location.contains("/restconf/data/example-sys:system/") && location.ends_with("banner"),
            "{location}"
        );
        let read = get(&handle, "/restconf/data/example-sys:system/banner")
            .await
            .json();
        assert_eq!(only_member(&read).1, &json!(banner));

        let again = send(
            &handle,
            "POST",
            "/restconf/data/example-sys:system",
            &[("Content-Type", YANG_DATA)],
            Some(&body),
        )
        .await;
        assert_errors(&again, 409);
        let tag = again.json()["ietf-restconf:errors"]["error"][0]["error-tag"].clone();
        assert_eq!(tag, json!("data-exists"));
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_plain_patch_merges_with_204() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let contact = rnd("ops");
        let body =
            serde_json::to_vec(&json!({ "example-sys:system": { "contact": contact } })).unwrap();

        let resp = send(
            &handle,
            "PATCH",
            "/restconf/data/example-sys:system",
            &[("Content-Type", YANG_DATA)],
            Some(&body),
        )
        .await;
        assert_eq!(resp.status, 204, "{}", resp.text());
        let read = get(&handle, "/restconf/data/example-sys:system")
            .await
            .json();
        let system = &read["example-sys:system"];
        assert_eq!(system["contact"], json!(contact));
        assert_eq!(system["hostname"], json!(fx.host), "merge keeps siblings");
        assert_eq!(system["ntp"]["server-address"], json!(fx.ntp));

        let missing = send(
            &handle,
            "PATCH",
            "/restconf/data/example-sys:absent",
            &[("Content-Type", YANG_DATA)],
            Some(br#"{"example-sys:absent":{}}"#),
        )
        .await;
        assert_errors(&missing, 404);
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_yang_patch_is_all_or_nothing_when_enabled() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let patch = |edits: Value| {
            serde_json::to_vec(&json!({
                "ietf-yang-patch:yang-patch": { "patch-id": rnd("patch"), "edit": edits }
            }))
            .unwrap()
        };

        // Disabled by default: the media type is refused.
        let disabled = start(config_with(data_tree(&fx))).await;
        let body = patch(json!([{
            "edit-id": "e1", "operation": "merge", "target": "/hostname",
            "value": { "example-sys:hostname": rnd("new") }
        }]));
        let resp = send(
            &disabled,
            "PATCH",
            "/restconf/data/example-sys:system",
            &[("Content-Type", YANG_PATCH)],
            Some(&body),
        )
        .await;
        assert_eq!(resp.status, 415, "{}", resp.text());
        disabled.stop().await;

        let data = with_options(
            data_tree(&fx),
            json!({ "yang-patch": true, "nonconfig": ["example-sys:system-state"] }),
        );
        let handle = start(config_with(data)).await;
        let path = "/restconf/data/example-sys:system";
        let (new_host, new_contact) = (rnd("new"), rnd("ops"));

        // The second edit fails (delete of an absent node): nothing of the first is kept.
        let failing = patch(json!([
            { "edit-id": "e1", "operation": "merge", "target": "/hostname",
              "value": { "example-sys:hostname": new_host } },
            { "edit-id": "e2", "operation": "delete", "target": "/absent-leaf" }
        ]));
        let resp = send(
            &handle,
            "PATCH",
            path,
            &[("Content-Type", YANG_PATCH)],
            Some(&failing),
        )
        .await;
        assert!(
            (400..500).contains(&resp.status),
            "status {} body {}",
            resp.status,
            resp.text()
        );
        let read = get(&handle, path).await.json();
        assert_eq!(read["example-sys:system"]["hostname"], json!(fx.host));

        let working = patch(json!([
            { "edit-id": "e1", "operation": "merge", "target": "/hostname",
              "value": { "example-sys:hostname": new_host } },
            { "edit-id": "e2", "operation": "create", "target": "/contact",
              "value": { "example-sys:contact": new_contact } }
        ]));
        let resp = send(
            &handle,
            "PATCH",
            path,
            &[("Content-Type", YANG_PATCH)],
            Some(&working),
        )
        .await;
        assert_eq!(resp.status, 200, "{}", resp.text());
        let read = get(&handle, path).await.json();
        assert_eq!(read["example-sys:system"]["hostname"], json!(new_host));
        assert_eq!(read["example-sys:system"]["contact"], json!(new_contact));
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_delete_removes_and_gives_404_when_absent() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let path = "/restconf/data/example-sys:system/ntp";

        let first = send(&handle, "DELETE", path, &[], None).await;
        assert_eq!(first.status, 204, "{}", first.text());
        assert!(first.body.is_empty());
        assert_errors(&get(&handle, path).await, 404);
        let sibling = get(&handle, "/restconf/data/example-sys:system/hostname").await;
        assert_eq!(sibling.status, 200);

        let second = send(&handle, "DELETE", path, &[], None).await;
        assert_errors(&second, 404);
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_etag_and_if_match_conflict_gives_412() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let path = "/restconf/data/example-sys:system/hostname";
        let body =
            |name: &str| serde_json::to_vec(&json!({ "example-sys:hostname": name })).unwrap();

        let first = get(&handle, path).await;
        let etag1 = first.header("etag").expect("ETag header").to_owned();
        assert!(!etag1.is_empty());
        assert_eq!(
            get(&handle, path).await.header("etag"),
            Some(etag1.as_str())
        );

        let new_name = rnd("host");
        let resp = send(
            &handle,
            "PUT",
            path,
            &[("Content-Type", YANG_DATA), ("If-Match", &etag1)],
            Some(&body(&new_name)),
        )
        .await;
        assert_eq!(resp.status, 204, "{}", resp.text());
        let etag2 = get(&handle, path).await.header("etag").unwrap().to_owned();
        assert_ne!(etag1, etag2, "a write changes the ETag");

        let stale_name = rnd("stale");
        let stale = send(
            &handle,
            "PUT",
            path,
            &[("Content-Type", YANG_DATA), ("If-Match", &etag1)],
            Some(&body(&stale_name)),
        )
        .await;
        assert_errors(&stale, 412);
        let read = get(&handle, path).await.json();
        assert_eq!(
            only_member(&read).1,
            &json!(new_name),
            "refused write changes nothing"
        );

        let current = send(
            &handle,
            "PUT",
            path,
            &[("Content-Type", YANG_DATA), ("If-Match", &etag2)],
            Some(&body(&stale_name)),
        )
        .await;
        assert_eq!(current.status, 204);
        handle.stop().await;
    }

    // ------------------------------------------------------------------------------------
    // Operations, YANG library, events
    // ------------------------------------------------------------------------------------

    #[tokio::test]
    async fn rcs_operations_post_runs_a_scripted_rpc_and_returns_output() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let status = rnd("status");
        let data = with_member(
            data_tree(&fx),
            "nos-sim:rpcs",
            json!({
                "example-sys:reboot": { "example-sys:output": { "status": status } },
                "example-sys:ping": null
            }),
        );
        let handle = start(config_with(data)).await;
        let input = serde_json::to_vec(&json!({ "example-sys:input": { "delay": 5 } })).unwrap();

        let resp = send(
            &handle,
            "POST",
            "/restconf/operations/example-sys:reboot",
            &[("Content-Type", YANG_DATA)],
            Some(&input),
        )
        .await;
        assert_eq!(resp.status, 200, "{}", resp.text());
        assert!(resp.header("content-type").unwrap().starts_with(YANG_DATA));
        assert_eq!(resp.json()["example-sys:output"]["status"], json!(status));

        let no_output = send(
            &handle,
            "POST",
            "/restconf/operations/example-sys:ping",
            &[("Content-Type", YANG_DATA)],
            None,
        )
        .await;
        assert_eq!(no_output.status, 204, "{}", no_output.text());

        let unknown = send(
            &handle,
            "POST",
            "/restconf/operations/example-sys:unknown",
            &[("Content-Type", YANG_DATA)],
            Some(&input),
        )
        .await;
        assert_errors(&unknown, 404);
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_yang_library_lists_the_configured_modules() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let (m1, m2) = (rnd("module-a"), rnd("module-b"));
        let data = with_member(data_tree(&fx), "nos-sim:modules", json!([m1, m2]));
        let handle = start(config_with(data)).await;

        let resp = get(&handle, "/restconf/data/ietf-yang-library:yang-library").await;
        assert_eq!(resp.status, 200, "{}", resp.text());
        let body = resp.json();
        assert!(
            body.get("ietf-yang-library:yang-library").is_some(),
            "{body}"
        );
        let text = resp.text();
        assert!(text.contains(&m1) && text.contains(&m2), "{text}");
        assert!(text.contains("ietf-yang-library"), "{text}");
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_event_stream_delivers_notifications_as_server_sent_events() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let events: Vec<Value> = (1..=3)
            .map(|seq| json!({ "example-sys:link-event": { "seq": seq, "interface": "eth0" } }))
            .collect();
        let data = with_member(
            data_tree(&fx),
            "nos-sim:notifications",
            Value::Array(events),
        );
        let handle = start(config_with(data)).await;

        let mut tls = connect(&handle).await.unwrap();
        let request = build_request(
            "GET",
            "/streams/NETCONF/JSON",
            &[("Accept", "text/event-stream")],
            None,
        );
        tls.write_all(&request).await.unwrap();
        tls.flush().await.unwrap();

        let deadline = Instant::now() + IO_TIMEOUT;
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut payloads: Vec<String> = Vec::new();
        let mut head = None;
        while Instant::now() < deadline && payloads.len() < 3 {
            let wait = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(wait, tls.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                _ => break,
            }
            if head.is_none() {
                head = parse_head(&raw);
            }
            if let Some((_, headers, offset)) = &head {
                let rest = &raw[*offset..];
                let body = if is_chunked(headers) {
                    dechunk(rest)
                } else {
                    rest.to_vec()
                };
                payloads = String::from_utf8_lossy(&body)
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:"))
                    .map(|l| l.trim().to_owned())
                    .collect();
            }
        }
        let (status, headers, _) = head.expect("HTTP response head");
        assert_eq!(status, 200);
        let content_type = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map_or("", |(_, v)| v.as_str());
        assert!(
            content_type.starts_with("text/event-stream"),
            "{content_type}"
        );
        assert!(payloads.len() >= 3, "events received: {payloads:?}");
        for (index, payload) in payloads.iter().take(3).enumerate() {
            let value: Value = serde_json::from_str(payload).unwrap();
            assert_eq!(
                find_key(&value, "seq"),
                Some(i64::try_from(index + 1).unwrap())
            );
        }
        drop(tls);
        handle.stop().await;
    }

    // ------------------------------------------------------------------------------------
    // Faults, journal, limits, out-of-band changes
    // ------------------------------------------------------------------------------------

    #[tokio::test]
    async fn rcs_fault_injection_status_delay_drop_and_bad_json() {
        // exigence: BRIEF-TEST-6
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let path = "/restconf/data/example-sys:system/hostname";

        handle
            .inject(SimulatedFailure::HttpStatus {
                status: 503,
                body: None,
            })
            .await;
        assert_eq!(get(&handle, path).await.status, 503);
        assert_eq!(
            get(&handle, path).await.status,
            200,
            "a fault applies to one request"
        );

        let delay = Duration::from_millis(300);
        handle
            .inject(SimulatedFailure::Delay { duration: delay })
            .await;
        let started = Instant::now();
        let delayed = get(&handle, path).await;
        assert!(
            started.elapsed() >= delay,
            "elapsed {:?}",
            started.elapsed()
        );
        assert_eq!(delayed.status, 200);

        handle.inject(SimulatedFailure::ConnectionCut).await;
        assert!(try_send(&handle, "GET", path, &[], None).await.is_err());
        assert_eq!(get(&handle, path).await.status, 200);

        handle.inject(SimulatedFailure::InvalidJson).await;
        let broken = get(&handle, path).await;
        assert!(
            serde_json::from_slice::<Value>(&broken.body).is_err(),
            "body parsed: {}",
            broken.text()
        );
        let healthy = get(&handle, path).await;
        assert_eq!(healthy.status, 200);
        assert!(serde_json::from_slice::<Value>(&healthy.body).is_ok());
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_journal_lists_requests_without_authentication_values() {
        // exigence: BRIEF-SEC-5
        let fx = fixture();
        let (user, password, token) = (rnd("user"), rnd("pw"), rnd("token"));
        let mut config = config_with(data_tree(&fx));
        config.basic_users.insert(user.clone(), password.clone());
        config.bearer_tokens.push(token.clone());
        let handle = start(config).await;

        let credentials = basic(&user, &password);
        let bearer = format!("Bearer {token}");
        let location = rnd("rack");
        let body = serde_json::to_vec(&json!({ "example-sys:location": location })).unwrap();
        let ok = send(
            &handle,
            "GET",
            "/restconf/data/example-sys:system/hostname",
            &[("Authorization", &credentials)],
            None,
        )
        .await;
        assert_eq!(ok.status, 200, "{}", ok.text());
        let created = send(
            &handle,
            "PUT",
            "/restconf/data/example-sys:system/location",
            &[("Authorization", &bearer), ("Content-Type", YANG_DATA)],
            Some(&body),
        )
        .await;
        assert_eq!(created.status, 201, "{}", created.text());
        let wrong = basic(&user, &rnd("wrong"));
        let denied = send(
            &handle,
            "GET",
            "/restconf/data",
            &[("Authorization", &wrong)],
            None,
        )
        .await;
        assert_eq!(denied.status, 401);

        let log = handle.log().await;
        let get_entry = log
            .iter()
            .find(|e| e.method == "GET" && e.path.contains("example-sys:system/hostname"))
            .expect("GET entry");
        assert!(get_entry.body.is_empty());
        let put_entry = log
            .iter()
            .find(|e| e.method == "PUT" && e.path.contains("example-sys:system/location"))
            .expect("PUT entry");
        assert!(put_entry.body.contains(&location));

        let dump = format!("{log:?}");
        let lowered = dump.to_ascii_lowercase();
        assert!(!lowered.contains("authorization"), "{dump}");
        let encoded = b64(format!("{user}:{password}").as_bytes());
        for secret in [password.as_str(), token.as_str(), encoded.as_str()] {
            assert!(!dump.contains(secret), "secret in the journal: {dump}");
        }
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_malformed_json_and_wrong_media_type_give_400_and_415() {
        // exigence: BRIEF-TEST-3
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let path = "/restconf/data/example-sys:system/location";

        let malformed = send(
            &handle,
            "PUT",
            path,
            &[("Content-Type", YANG_DATA)],
            Some(b"{\"example-sys:location\": "),
        )
        .await;
        assert_errors(&malformed, 400);

        let plain = send(
            &handle,
            "PUT",
            path,
            &[("Content-Type", "text/plain")],
            Some(br#"{"example-sys:location":"rack"}"#),
        )
        .await;
        assert_eq!(plain.status, 415, "{}", plain.text());

        let operation = send(
            &handle,
            "POST",
            "/restconf/operations/example-sys:reboot",
            &[("Content-Type", "text/plain")],
            Some(b"x"),
        )
        .await;
        assert_eq!(operation.status, 415, "{}", operation.text());
        // Neither request changed the data.
        assert_errors(&get(&handle, path).await, 404);
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_request_body_size_limit_gives_413() {
        // exigence: BRIEF-SEC-1
        let fx = fixture();
        let data = with_options(
            data_tree(&fx),
            json!({ "max-body-bytes": 512, "nonconfig": ["example-sys:system-state"] }),
        );
        let handle = start(config_with(data)).await;
        let path = "/restconf/data/example-sys:system/location";

        let large =
            serde_json::to_vec(&json!({ "example-sys:location": "x".repeat(8192) })).unwrap();
        let resp = send(
            &handle,
            "PUT",
            path,
            &[("Content-Type", YANG_DATA)],
            Some(&large),
        )
        .await;
        assert_eq!(resp.status, 413, "{}", resp.text());
        assert_errors(&get(&handle, path).await, 404);

        let small = serde_json::to_vec(&json!({ "example-sys:location": "rack" })).unwrap();
        assert!(small.len() < 512);
        let resp = send(
            &handle,
            "PUT",
            path,
            &[("Content-Type", YANG_DATA)],
            Some(&small),
        )
        .await;
        assert_eq!(resp.status, 201, "{}", resp.text());
        handle.stop().await;
    }

    #[tokio::test]
    async fn rcs_out_of_band_change_through_the_handle_changes_etag_and_data() {
        // exigence: BRIEF-TEST-4
        let fx = fixture();
        let handle = start(config_with(data_tree(&fx))).await;
        let path = "/restconf/data/example-sys:system/hostname";

        let before = get(&handle, path).await;
        let etag_before = before.header("etag").expect("ETag header").to_owned();
        let logged_before = handle.log().await.len();

        let new_host = rnd("host");
        let new_ntp = rnd("ntp");
        let returned = handle
            .change_out_of_band(json!({
                "example-sys:system": {
                    "hostname": new_host,
                    "ntp": { "server-address": new_ntp }
                }
            }))
            .await
            .unwrap();
        assert!(!returned.is_empty());

        let after = get(&handle, path).await;
        assert_eq!(after.status, 200, "{}", after.text());
        let body = after.json();
        assert_eq!(only_member(&body).1, &json!(new_host));
        let etag_after = after.header("etag").expect("ETag header");
        assert_ne!(etag_after, etag_before);

        // A write conditioned on the old ETag now fails.
        let stale = send(
            &handle,
            "PUT",
            path,
            &[("Content-Type", YANG_DATA), ("If-Match", &etag_before)],
            Some(br#"{"example-sys:hostname":"late"}"#),
        )
        .await;
        assert_errors(&stale, 412);

        // The change itself is not a request: only the read and the write are logged.
        let log = handle.log().await;
        assert_eq!(log.len(), logged_before + 2, "{log:?}");
        assert!(log.iter().all(|e| e.method == "GET" || e.method == "PUT"));
        handle.stop().await;
    }
}
