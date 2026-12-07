//! Integration and security tests for `nos_north::aaa::{mod,cache,oidc}` (`WP-F4-2`).
//!
//! All asymmetric JWK keys (`RS256`, `PS256`, `ES256`, `ES384`, `EdDSA`) and X.509 certificates
//! are generated dynamically in memory at test execution using `aws-lc-rs` and `rcgen`.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        Ed25519KeyPair, KeyPair as _, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
        RSA_PSS_SHA256,
    };
    use nos_north::aaa::cache::AaaCache;
    use nos_north::aaa::oidc::{AllowedJwsAlg, MAX_JWT_BYTES, OidcConfig, OidcVerifier};
    use nos_north::aaa::{
        AaaObserver, AaaOutcomeMetric, AaaProviderKind, JwksRefreshOutcome, ProviderOutcome,
        SecretSource, base64url_encode,
    };
    use nos_north::tls::{Listener, Method};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair as RcgenKeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "nos-aaa-oidc-{prefix}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn write_file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, bytes).expect("write temp file");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct DynamicIdpKeys {
        rsa: RsaKeyPair,
        ec_p256: EcdsaKeyPair,
        ec_p384: EcdsaKeyPair,
        ed25519: Ed25519KeyPair,
    }

    impl DynamicIdpKeys {
        fn generate() -> Self {
            Self {
                rsa: RsaKeyPair::generate(KeySize::Rsa2048).expect("generate RSA-2048"),
                ec_p256: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
                    .expect("generate P-256"),
                ec_p384: EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
                    .expect("generate P-384"),
                ed25519: Ed25519KeyPair::generate().expect("generate Ed25519"),
            }
        }

        fn rsa_modulus_and_exponent(&self) -> (Vec<u8>, Vec<u8>) {
            // RFC 8017 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`
            fn read_der_tlv(input: &[u8], expected_tag: u8) -> (&[u8], &[u8]) {
                assert!(!input.is_empty() && input[0] == expected_tag);
                let b1 = input[1];
                let (hdr_len, content_len) = if b1 & 0x80 == 0 {
                    (2usize, usize::from(b1))
                } else {
                    let nbytes = usize::from(b1 & 0x7F);
                    let mut acc = 0usize;
                    for &b in &input[2..2 + nbytes] {
                        acc = (acc << 8) | usize::from(b);
                    }
                    (2 + nbytes, acc)
                };
                (
                    &input[hdr_len..hdr_len + content_len],
                    &input[hdr_len + content_len..],
                )
            }
            let der = self.rsa.public_key().as_ref();
            let (seq, rest) = read_der_tlv(der, 0x30);
            assert!(rest.is_empty());
            let (mut n, after_n) = read_der_tlv(seq, 0x02);
            let (mut e, after_e) = read_der_tlv(after_n, 0x02);
            assert!(after_e.is_empty());
            while n.first() == Some(&0) {
                n = &n[1..];
            }
            while e.first() == Some(&0) {
                e = &e[1..];
            }
            (n.to_vec(), e.to_vec())
        }

        fn rsa_jwk(&self, kid: &str) -> Value {
            let (n, e) = self.rsa_modulus_and_exponent();
            json!({
                "kty": "RSA",
                "use": "sig",
                "kid": kid,
                "n": base64url_encode(&n),
                "e": base64url_encode(&e),
            })
        }

        fn ec_p256_jwk(&self, kid: &str) -> Value {
            let raw = self.ec_p256.public_key().as_ref();
            assert_eq!(raw.len(), 65);
            assert_eq!(raw[0], 0x04);
            json!({
                "kty": "EC",
                "crv": "P-256",
                "use": "sig",
                "alg": "ES256",
                "kid": kid,
                "x": base64url_encode(&raw[1..33]),
                "y": base64url_encode(&raw[33..65]),
            })
        }

        fn ec_p384_jwk(&self, kid: &str) -> Value {
            let raw = self.ec_p384.public_key().as_ref();
            assert_eq!(raw.len(), 97);
            assert_eq!(raw[0], 0x04);
            json!({
                "kty": "EC",
                "crv": "P-384",
                "use": "sig",
                "alg": "ES384",
                "kid": kid,
                "x": base64url_encode(&raw[1..49]),
                "y": base64url_encode(&raw[49..97]),
            })
        }

        fn ed25519_jwk(&self, kid: &str) -> Value {
            let raw = self.ed25519.public_key().as_ref();
            json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid,
                "x": base64url_encode(raw),
            })
        }

        fn full_jwks_bytes(&self, suffix: &str) -> Vec<u8> {
            serde_json::to_vec(&json!({
                "keys": [
                    self.rsa_jwk(&format!("rsa-{suffix}")),
                    self.ec_p256_jwk(&format!("es256-{suffix}")),
                    self.ec_p384_jwk(&format!("es384-{suffix}")),
                    self.ed25519_jwk(&format!("eddsa-{suffix}")),
                ]
            }))
            .expect("serialize JWKS")
        }

        fn sign_jwt(
            &self,
            alg: AllowedJwsAlg,
            kid: &str,
            extra_headers: Option<&Value>,
            claims: &Value,
        ) -> String {
            let mut hdr = json!({
                "alg": alg.as_str(),
                "typ": "at+jwt",
                "kid": kid,
            });
            if let (Some(dst), Some(extra)) = (
                hdr.as_object_mut(),
                extra_headers.and_then(Value::as_object),
            ) {
                for (k, v) in extra {
                    dst.insert(k.clone(), v.clone());
                }
            }
            let h_b64 = base64url_encode(&serde_json::to_vec(&hdr).expect("hdr json"));
            let p_b64 = base64url_encode(&serde_json::to_vec(claims).expect("claims json"));
            let signing_input = format!("{h_b64}.{p_b64}");
            let rng = SystemRandom::new();
            let sig_bytes: Vec<u8> = match alg {
                AllowedJwsAlg::Rs256 => {
                    let mut sig = vec![0u8; self.rsa.public_modulus_len()];
                    self.rsa
                        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
                        .expect("RS256 sign");
                    sig
                }
                AllowedJwsAlg::Rs384 => {
                    let mut sig = vec![0u8; self.rsa.public_modulus_len()];
                    self.rsa
                        .sign(&RSA_PKCS1_SHA384, &rng, signing_input.as_bytes(), &mut sig)
                        .expect("RS384 sign");
                    sig
                }
                AllowedJwsAlg::Rs512 => {
                    let mut sig = vec![0u8; self.rsa.public_modulus_len()];
                    self.rsa
                        .sign(&RSA_PKCS1_SHA512, &rng, signing_input.as_bytes(), &mut sig)
                        .expect("RS512 sign");
                    sig
                }
                AllowedJwsAlg::Ps256 => {
                    let mut sig = vec![0u8; self.rsa.public_modulus_len()];
                    self.rsa
                        .sign(&RSA_PSS_SHA256, &rng, signing_input.as_bytes(), &mut sig)
                        .expect("PS256 sign");
                    sig
                }
                AllowedJwsAlg::Es256 => self
                    .ec_p256
                    .sign(&rng, signing_input.as_bytes())
                    .expect("ES256 sign")
                    .as_ref()
                    .to_vec(),
                AllowedJwsAlg::Es384 => self
                    .ec_p384
                    .sign(&rng, signing_input.as_bytes())
                    .expect("ES384 sign")
                    .as_ref()
                    .to_vec(),
                AllowedJwsAlg::EdDsa => self
                    .ed25519
                    .sign(signing_input.as_bytes())
                    .as_ref()
                    .to_vec(),
            };
            format!("{signing_input}.{}", base64url_encode(&sig_bytes))
        }
    }

    #[derive(Clone)]
    enum MockHttpReply {
        Json200(Vec<u8>),
        Redirect302(String),
    }

    struct MockJwksServer {
        addr: SocketAddr,
        ca_file: PathBuf,
        _dir: TempDir,
        requests: Arc<AtomicUsize>,
        reply: Arc<RwLock<MockHttpReply>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockJwksServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl MockJwksServer {
        async fn start(initial: MockHttpReply) -> Self {
            let dir = TempDir::new("jwks");
            let ca_key = RcgenKeyPair::generate().expect("ca key");
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "NOS Test IdP Root CA");
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-signed");
            let ca_file = dir.write_file("idp-ca.crt", ca_cert.pem().as_bytes(), 0o644);
            let issuer = Issuer::new(ca_params, ca_key);

            let srv_key = RcgenKeyPair::generate().expect("srv key");
            let mut srv_params = CertificateParams::new(Vec::<String>::new()).expect("srv params");
            srv_params
                .distinguished_name
                .push(DnType::CommonName, "127.0.0.1");
            srv_params.subject_alt_names = vec![
                SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
                SanType::DnsName("localhost".try_into().expect("dns")),
            ];
            srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let srv_cert = srv_params.signed_by(&srv_key, &issuer).expect("srv cert");

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .expect("tls versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(srv_cert.der().as_ref().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
                )
                .expect("server tls config");
            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local_addr");
            let requests = Arc::new(AtomicUsize::new(0));
            let reply = Arc::new(RwLock::new(initial));

            let req_counter = Arc::clone(&requests);
            let reply_state = Arc::clone(&reply);
            let task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let req_counter = Arc::clone(&req_counter);
                    let reply_state = Arc::clone(&reply_state);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf).await;
                        req_counter.fetch_add(1, Ordering::SeqCst);
                        let current = reply_state.read().expect("reply lock").clone();
                        let raw = match current {
                        MockHttpReply::Json200(body) => {
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(&body);
                            out
                        }
                        MockHttpReply::Redirect302(loc) => format!(
                            "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes(),
                    };
                        let _ = tls.write_all(&raw).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });

            Self {
                addr,
                ca_file,
                _dir: dir,
                requests,
                reply,
                task,
            }
        }

        fn url(&self) -> String {
            format!(
                "https://127.0.0.1:{}/realms/backbone/certs",
                self.addr.port()
            )
        }
    }

    #[derive(Default)]
    struct RecordingObserver {
        refreshes: Mutex<Vec<JwksRefreshOutcome>>,
        cached_keys: AtomicUsize,
    }

    impl AaaObserver for RecordingObserver {
        fn observe_request(
            &self,
            _provider: AaaProviderKind,
            _outcome: AaaOutcomeMetric,
            _duration: Duration,
        ) {
        }

        fn observe_jwks_keys_cached(&self, count: usize) {
            self.cached_keys.store(count, Ordering::SeqCst);
        }

        fn observe_jwks_refresh(&self, outcome: JwksRefreshOutcome) {
            self.refreshes.lock().expect("lock").push(outcome);
        }
    }

    fn sample_oidc_config(jwks_uri: String, ca_file: PathBuf) -> OidcConfig {
        let mut mapping = BTreeMap::new();
        mapping.insert("netops-ro".to_owned(), "noc-n1".to_owned());
        mapping.insert("netops-rw".to_owned(), "ing-reseau".to_owned());
        mapping.insert("netops-superadmin".to_owned(), "admins".to_owned());
        OidcConfig {
            issuer: "https://sso.operateur.internal/realms/backbone".to_owned(),
            jwks_uri,
            audience: "nos-orchestrator".to_owned(),
            ca_file: Some(ca_file),
            allowed_algorithms: vec![
                AllowedJwsAlg::Rs256,
                AllowedJwsAlg::Rs384,
                AllowedJwsAlg::Rs512,
                AllowedJwsAlg::Ps256,
                AllowedJwsAlg::Es256,
                AllowedJwsAlg::Es384,
                AllowedJwsAlg::EdDsa,
            ],
            username_claim: "preferred_username".to_owned(),
            groups_claims: vec!["groups".to_owned(), "realm_access.roles".to_owned()],
            group_mapping: mapping,
            clock_skew_s: 30,
            http_timeout: Duration::from_secs(3),
            jwks_refresh: Duration::from_secs(300),
            jwks_unknown_kid_cooldown: Duration::from_secs(30),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verifies_all_asymmetric_algorithms_and_maps_groups() {
        let keys = DynamicIdpKeys::generate();
        let server =
            MockJwksServer::start(MockHttpReply::Json200(keys.full_jwks_bytes("v1"))).await;
        let observer = Arc::new(RecordingObserver::default());
        let cfg = sample_oidc_config(server.url(), server.ca_file.clone());
        let verifier =
            OidcVerifier::try_new_with_observer(cfg, Arc::clone(&observer) as Arc<dyn AaaObserver>)
                .expect("verifier");

        let now_sec = 1_800_000_000u64;
        let now = UNIX_EPOCH + Duration::from_secs(now_sec);
        let claims = json!({
            "iss": "https://sso.operateur.internal/realms/backbone",
            "aud": ["other-service", "nos-orchestrator"],
            "exp": now_sec + 300,
            "nbf": now_sec - 10,
            "preferred_username": "alice_noc",
            "groups": ["netops-ro", "unmapped-rogue-admins"],
            "realm_access": {
                "roles": ["netops-rw"]
            }
        });

        let cases = [
            (AllowedJwsAlg::Rs256, "rsa-v1"),
            (AllowedJwsAlg::Rs384, "rsa-v1"),
            (AllowedJwsAlg::Rs512, "rsa-v1"),
            (AllowedJwsAlg::Ps256, "rsa-v1"),
            (AllowedJwsAlg::Es256, "es256-v1"),
            (AllowedJwsAlg::Es384, "es384-v1"),
            (AllowedJwsAlg::EdDsa, "eddsa-v1"),
        ];
        let ip = IpAddr::from([192, 0, 2, 11]);
        for (alg, kid) in cases {
            let jwt = keys.sign_jwt(alg, kid, None, &claims);
            let outcome = verifier
                .verify_token_at(&jwt, ip, Listener::Restconf, now)
                .await;
            match outcome {
                ProviderOutcome::Authenticated {
                    identity,
                    expires_at,
                } => {
                    assert_eq!(identity.name, "alice_noc");
                    assert_eq!(identity.method, Method::Bearer);
                    assert_eq!(
                        identity.external_groups(),
                        &["noc-n1".to_owned(), "ing-reseau".to_owned()],
                        "failed on {alg:?}"
                    );
                    assert_eq!(
                        expires_at,
                        Some(UNIX_EPOCH + Duration::from_secs(now_sec + 300))
                    );
                }
                other => panic!("expected Authenticated for {alg:?}, got {other:?}"),
            }
        }

        // All 7 verifications must have reused the single initial JWKS fetch!
        assert_eq!(server.requests.load(Ordering::SeqCst), 1);
        assert_eq!(observer.cached_keys.load(Ordering::SeqCst), 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_alg_none_hs256_forbidden_headers_and_tampered_signatures() {
        let keys = DynamicIdpKeys::generate();
        let server =
            MockJwksServer::start(MockHttpReply::Json200(keys.full_jwks_bytes("v1"))).await;
        let verifier =
            OidcVerifier::try_new(sample_oidc_config(server.url(), server.ca_file.clone()))
                .expect("verifier");
        let now_sec = 1_800_000_000u64;
        let now = UNIX_EPOCH + Duration::from_secs(now_sec);
        let claims = json!({
            "iss": "https://sso.operateur.internal/realms/backbone",
            "aud": "nos-orchestrator",
            "exp": now_sec + 120,
            "preferred_username": "alice",
        });
        let ip = IpAddr::from([192, 0, 2, 99]);

        // 1. `alg: "none"` and `alg: "HS256"` confusion attacks
        for bad_alg in ["none", "None", "NONE", "HS256", "HS384", "HS512"] {
            let h = base64url_encode(
                &serde_json::to_vec(&json!({"alg": bad_alg, "typ": "JWT", "kid": "rsa-v1"}))
                    .expect("json"),
            );
            let p = base64url_encode(&serde_json::to_vec(&claims).expect("json"));
            let (rsa_n, _) = keys.rsa_modulus_and_exponent();
            let hmac_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &rsa_n);
            let forged_sig = aws_lc_rs::hmac::sign(&hmac_key, format!("{h}.{p}").as_bytes());
            let forged = format!("{h}.{p}.{}", base64url_encode(forged_sig.as_ref()));
            assert!(
                matches!(
                    verifier
                        .verify_token_at(&forged, ip, Listener::Restconf, now)
                        .await,
                    ProviderOutcome::Denied { .. }
                ),
                "algorithm {bad_alg} must be rejected"
            );
        }

        // 2. SSRF & key-injection headers (`jku`, `x5u`, `jwk`, `x5c`, `crit`)
        for forbidden in ["jku", "x5u", "jwk", "x5c", "crit"] {
            let extra = json!({ forbidden: "https://attacker.invalid/jwks.json" });
            let jwt = keys.sign_jwt(AllowedJwsAlg::EdDsa, "eddsa-v1", Some(&extra), &claims);
            assert!(
                matches!(
                    verifier
                        .verify_token_at(&jwt, ip, Listener::Restconf, now)
                        .await,
                    ProviderOutcome::Denied { .. }
                ),
                "forbidden header `{forbidden}` must be rejected"
            );
        }

        // 3. Key-type confusion (`ES256` header pointing at `rsa-v1` kid) and corrupted signature
        let confused = keys.sign_jwt(AllowedJwsAlg::Es256, "rsa-v1", None, &claims);
        assert!(matches!(
            verifier
                .verify_token_at(&confused, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Denied { .. }
        ));

        let valid = keys.sign_jwt(AllowedJwsAlg::EdDsa, "eddsa-v1", None, &claims);
        let mut parts: Vec<&str> = valid.split('.').collect();
        let mut sig = nos_north::aaa::base64url_decode(parts[2]).expect("sig");
        sig[0] ^= 0x01;
        let corrupted_sig = base64url_encode(&sig);
        parts[2] = &corrupted_sig;
        let tampered = parts.join(".");
        assert!(matches!(
            verifier
                .verify_token_at(&tampered, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Denied { .. }
        ));

        // 4. Oversized JWT (> 16 KiB) rejected before network or Base64 decoding
        let cold_server =
            MockJwksServer::start(MockHttpReply::Json200(keys.full_jwks_bytes("v1"))).await;
        let cold_verifier = OidcVerifier::try_new(sample_oidc_config(
            cold_server.url(),
            cold_server.ca_file.clone(),
        ))
        .expect("cold verifier");
        let huge = format!("a.b.{}", "A".repeat(MAX_JWT_BYTES));
        assert!(matches!(
            cold_verifier
                .verify_token_at(&huge, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Denied { .. }
        ));
        assert_eq!(cold_server.requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enforces_kid_rotation_anti_stampede_cooldown_and_no_http_redirect() {
        let keys_v1 = DynamicIdpKeys::generate();
        let keys_v2 = DynamicIdpKeys::generate();
        let server =
            MockJwksServer::start(MockHttpReply::Json200(keys_v1.full_jwks_bytes("v1"))).await;
        let observer = Arc::new(RecordingObserver::default());
        let verifier = OidcVerifier::try_new_with_observer(
            sample_oidc_config(server.url(), server.ca_file.clone()),
            Arc::clone(&observer) as Arc<dyn AaaObserver>,
        )
        .expect("verifier");

        let now_sec = 1_800_000_000u64;
        let now = UNIX_EPOCH + Duration::from_secs(now_sec);
        let claims = json!({
            "iss": "https://sso.operateur.internal/realms/backbone",
            "aud": "nos-orchestrator",
            "exp": now_sec + 300,
            "preferred_username": "bob",
        });
        let ip = IpAddr::from([192, 0, 2, 12]);

        // Warm the cache with `v1`.
        let jwt_v1 = keys_v1.sign_jwt(AllowedJwsAlg::EdDsa, "eddsa-v1", None, &claims);
        assert!(matches!(
            verifier
                .verify_token_at(&jwt_v1, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Authenticated { .. }
        ));
        assert_eq!(server.requests.load(Ordering::SeqCst), 1);

        // Rotate IdP JWKS to `v2`: the first token with `eddsa-v2` triggers 1 refresh and succeeds!
        *server.reply.write().expect("lock") =
            MockHttpReply::Json200(keys_v2.full_jwks_bytes("v2"));
        let jwt_v2 = keys_v2.sign_jwt(AllowedJwsAlg::EdDsa, "eddsa-v2", None, &claims);
        assert!(matches!(
            verifier
                .verify_token_at(&jwt_v2, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Authenticated { .. }
        ));
        assert_eq!(server.requests.load(Ordering::SeqCst), 2);

        // Now flood 100 JWTs with random unknown `kid`s: cooldown is already active from the unknown-kid
        // refresh (or triggers at most 1 refresh total on a freshly warmed verifier).
        let fresh_server =
            MockJwksServer::start(MockHttpReply::Json200(keys_v2.full_jwks_bytes("v2"))).await;
        let fresh_verifier = OidcVerifier::try_new(sample_oidc_config(
            fresh_server.url(),
            fresh_server.ca_file.clone(),
        ))
        .expect("fresh verifier");
        // Warm cache with 1 valid request (`requests == 1`).
        assert!(matches!(
            fresh_verifier
                .verify_token_at(&jwt_v2, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Authenticated { .. }
        ));
        assert_eq!(fresh_server.requests.load(Ordering::SeqCst), 1);

        // Send 100 unknown `kid`s -> only the 1st unknown `kid` triggers a refresh (`requests == 2`),
        // and the remaining 99 are blocked by the 30s anti-stampede cooldown!
        for i in 0..100usize {
            let bad_jwt = keys_v2.sign_jwt(
                AllowedJwsAlg::EdDsa,
                &format!("unknown-kid-{i}"),
                None,
                &claims,
            );
            assert!(matches!(
                fresh_verifier
                    .verify_token_at(&bad_jwt, ip, Listener::Restconf, now)
                    .await,
                ProviderOutcome::Denied { .. }
            ));
        }
        assert_eq!(
            fresh_server.requests.load(Ordering::SeqCst),
            2,
            "100 unknown kids must trigger only 1 JWKS refresh"
        );

        // Redirect 302 from JWKS server must NEVER be followed (anti-SSRF) -> Unreachable on cold cache.
        let redir_server = MockJwksServer::start(MockHttpReply::Redirect302(
            "https://169.254.169.254/latest/meta-data".to_owned(),
        ))
        .await;
        let redir_verifier = OidcVerifier::try_new(sample_oidc_config(
            redir_server.url(),
            redir_server.ca_file.clone(),
        ))
        .expect("redir verifier");
        assert!(matches!(
            redir_verifier
                .verify_token_at(&jwt_v2, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Unreachable { .. }
        ));

        // Plain `http://` JWKS URI must be rejected at configuration validation.
        let mut bad_cfg = sample_oidc_config(server.url(), server.ca_file.clone());
        bad_cfg.jwks_uri = "http://sso.operateur.internal/certs".to_owned();
        assert!(OidcVerifier::try_new(bad_cfg).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validates_iss_aud_exp_nbf_clock_skew_username_and_secret_0600() {
        let keys = DynamicIdpKeys::generate();
        let dir = TempDir::new("claims");
        let ca_key = RcgenKeyPair::generate().expect("ca");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).expect("self_signed");
        let ca_file = dir.write_file("ca.crt", ca_cert.pem().as_bytes(), 0o644);

        let verifier = OidcVerifier::try_new(sample_oidc_config(
            "https://sso.operateur.internal/certs".to_owned(),
            ca_file,
        ))
        .expect("verifier");
        verifier
            .seed_jwks_json(&keys.full_jwks_bytes("v1"))
            .expect("seed jwks");

        let base_sec = 1_800_000_000u64;
        let now = UNIX_EPOCH + Duration::from_secs(base_sec);
        let ip = IpAddr::from([192, 0, 2, 15]);

        // Expired by 20s (< 30s clock_skew_s) -> permitted; expired by 31s -> denied.
        let within_skew = keys.sign_jwt(
            AllowedJwsAlg::EdDsa,
            "eddsa-v1",
            None,
            &json!({
                "iss": "https://sso.operateur.internal/realms/backbone",
                "aud": "nos-orchestrator",
                "exp": base_sec - 20,
                "preferred_username": "carol",
            }),
        );
        assert!(matches!(
            verifier
                .verify_token_at(&within_skew, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Authenticated { .. }
        ));

        let past_skew = keys.sign_jwt(
            AllowedJwsAlg::EdDsa,
            "eddsa-v1",
            None,
            &json!({
                "iss": "https://sso.operateur.internal/realms/backbone",
                "aud": "nos-orchestrator",
                "exp": base_sec - 31,
                "preferred_username": "carol",
            }),
        );
        assert!(matches!(
            verifier
                .verify_token_at(&past_skew, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Denied { .. }
        ));

        // `nbf` 31s in the future (> 30s clock_skew_s) -> denied.
        let future_nbf = keys.sign_jwt(
            AllowedJwsAlg::EdDsa,
            "eddsa-v1",
            None,
            &json!({
                "iss": "https://sso.operateur.internal/realms/backbone",
                "aud": "nos-orchestrator",
                "exp": base_sec + 300,
                "nbf": base_sec + 31,
                "preferred_username": "carol",
            }),
        );
        assert!(matches!(
            verifier
                .verify_token_at(&future_nbf, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Denied { .. }
        ));

        // Valid UPN (`alice@corp.internal`) is accepted by `users::validate_name`.
        let upn_jwt = keys.sign_jwt(
            AllowedJwsAlg::EdDsa,
            "eddsa-v1",
            None,
            &json!({
                "iss": "https://sso.operateur.internal/realms/backbone",
                "aud": "nos-orchestrator",
                "exp": base_sec + 60,
                "preferred_username": "alice@corp.internal",
            }),
        );
        assert!(matches!(
            verifier
                .verify_token_at(&upn_jwt, ip, Listener::Restconf, now)
                .await,
            ProviderOutcome::Authenticated { .. }
        ));

        // Wrong `iss`, wrong `aud`, and unsafe usernames (`../root`, `-flag`, `alice;id`, empty, >64 chars).
        let overlong_user = "u".repeat(65);
        for bad_claims in [
            json!({"iss": "https://evil.invalid", "aud": "nos-orchestrator", "exp": base_sec + 60, "preferred_username": "carol"}),
            json!({"iss": "https://sso.operateur.internal/realms/backbone", "aud": "wrong-aud", "exp": base_sec + 60, "preferred_username": "carol"}),
            json!({"iss": "https://sso.operateur.internal/realms/backbone", "aud": "nos-orchestrator", "exp": base_sec + 60, "preferred_username": "../root"}),
            json!({"iss": "https://sso.operateur.internal/realms/backbone", "aud": "nos-orchestrator", "exp": base_sec + 60, "preferred_username": "-leadingdash"}),
            json!({"iss": "https://sso.operateur.internal/realms/backbone", "aud": "nos-orchestrator", "exp": base_sec + 60, "preferred_username": "alice;id"}),
            json!({"iss": "https://sso.operateur.internal/realms/backbone", "aud": "nos-orchestrator", "exp": base_sec + 60, "preferred_username": ""}),
            json!({"iss": "https://sso.operateur.internal/realms/backbone", "aud": "nos-orchestrator", "exp": base_sec + 60, "preferred_username": overlong_user}),
        ] {
            let jwt = keys.sign_jwt(AllowedJwsAlg::EdDsa, "eddsa-v1", None, &bad_claims);
            assert!(matches!(
                verifier
                    .verify_token_at(&jwt, ip, Listener::Restconf, now)
                    .await,
                ProviderOutcome::Denied { .. }
            ));
        }

        // SecretSource `0600` file accepted vs `0644` file rejected + `AaaCache` `min(ttl, jwt_exp)` check.
        let ok_secret = dir.write_file("radius-secret.dat", b"shared-secret-value\n", 0o600);
        let loaded = SecretSource::File(ok_secret).load().expect("0600 secret");
        assert_eq!(loaded.as_bytes(), b"shared-secret-value");

        let bad_secret = dir.write_file("world-readable.dat", b"shared-secret-value\n", 0o644);
        assert!(
            SecretSource::File(bad_secret).load().is_err(),
            "0644 secret_file must be rejected"
        );

        let cache = AaaCache::try_new(Duration::from_secs(120), 16).expect("cache");
        let id =
            nos_north::tls::Identity::new_value("carol", Method::Bearer, ip, Listener::Restconf);
        let jwt_exp = now + Duration::from_secs(15);
        cache.store("oidc", "", b"tok", &id, Some(jwt_exp), now);
        assert!(
            cache
                .lookup("oidc", "", b"tok", now + Duration::from_secs(14))
                .is_some()
        );
        assert!(
            cache
                .lookup("oidc", "", b"tok", now + Duration::from_secs(15))
                .is_none()
        );
    }
}
