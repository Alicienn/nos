//! Integration and security tests for `nos_north::aaa::composite::CompositeAuthenticator` and
//! HTTPS RESTCONF Bearer authentication (`WP-F4-4`).

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_north::aaa::cache::AaaCache;
    use nos_north::aaa::composite::{
        CompositeAuthenticator, CompositeConfig, ExternalPasswordProvider, FallbackPolicy,
    };
    use nos_north::aaa::oidc::{AllowedJwsAlg, OidcConfig, OidcVerifier};
    use nos_north::aaa::radius::{
        RADIUS_ATTR_FILTER_ID, RADIUS_ATTR_MESSAGE_AUTHENTICATOR, RADIUS_CODE_ACCESS_ACCEPT,
        RadiusClient, RadiusConfig, RadiusServerConfig, hmac_md5,
    };
    use nos_north::aaa::tacacs::{
        TAC_PLUS_AUTHEN, TAC_PLUS_AUTHEN_STATUS_FAIL, TacacsClient, TacacsConfig, TacacsHeader,
        TacacsServerConfig, obfuscate_body_md5,
    };
    use nos_north::aaa::{
        AaaObserver, AaaOutcomeMetric, AaaProviderKind, JwksRefreshOutcome, SecretValue,
        base64url_encode,
    };
    use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
    use nos_north::restconf::start_https;
    use nos_north::tls::{
        AccessAction, Authenticator, ConfigTls, Core, Datastore, FutureCore, Identity, Listener,
        ListenerLimits, ListenersContext, Method, NorthboundTarget, ReadVersion,
    };
    use nos_north::users::{LocalAuthenticator, UserBase};
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::RootCertStore;
    use rustls::pki_types::CertificateDer;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio_rustls::TlsConnector;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let s = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let p = std::env::temp_dir()
                .join(format!("nos-aaa-comp-{}-{s}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }

        fn write(&self, name: &str, data: &[u8], mode: u32) -> PathBuf {
            let p = self.0.join(name);
            std::fs::write(&p, data).expect("write");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct SpyObserver {
        events: Mutex<Vec<(AaaProviderKind, AaaOutcomeMetric)>>,
    }

    impl AaaObserver for SpyObserver {
        fn observe_request(
            &self,
            provider: AaaProviderKind,
            outcome: AaaOutcomeMetric,
            _duration: Duration,
        ) {
            self.events.lock().expect("lock").push((provider, outcome));
        }

        fn observe_jwks_keys_cached(&self, _count: usize) {}

        fn observe_jwks_refresh(&self, _outcome: JwksRefreshOutcome) {}
    }

    fn build_local_authenticator(
        dir: &TempDir,
        accounts: &[(&str, &str)],
    ) -> Arc<dyn Authenticator> {
        let db_path = dir.0.join("utilisateurs.json");
        let mut base = UserBase::open(&db_path).expect("open UserBase");
        for &(user, pass) in accounts {
            base.create(user, pass).expect("create user");
        }
        let auth = LocalAuthenticator::try_new(
            Arc::new(RwLock::new(base)),
            Vec::new(),
            Duration::from_secs(30),
            2,
        )
        .expect("LocalAuthenticator");
        Arc::new(auth)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn explicit_tacacs_denial_never_falls_back_to_radius_or_local_user_db() {
        let dir = TempDir::new();
        // `"revoked_bob"` still has a valid password in the local `utilisateurs.json`!
        let local = build_local_authenticator(
            &dir,
            &[
                ("revoked_bob", "StaleLocalPassword123!"),
                ("breakglass_admin", "EmergencyRoot99!"),
            ],
        );

        // Primary TACACS+ explicitly rejects `"revoked_bob"` (`TAC_PLUS_AUTHEN_STATUS_FAIL`).
        let tacacs_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let tacacs_addr = tacacs_listener.local_addr().expect("addr");
        let tacacs_hits = Arc::new(AtomicUsize::new(0));
        let tacacs_hits_c = Arc::clone(&tacacs_hits);
        let tac_task = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = tacacs_listener.accept().await {
                tacacs_hits_c.fetch_add(1, Ordering::SeqCst);
                let mut hdr_b = [0u8; 12];
                if tcp.read_exact(&mut hdr_b).await.is_err() {
                    continue;
                }
                let hdr = TacacsHeader::decode(hdr_b);
                let mut body = vec![0u8; hdr.length as usize];
                if tcp.read_exact(&mut body).await.is_err() {
                    continue;
                }
                if hdr.packet_type == TAC_PLUS_AUTHEN {
                    let mut reply = vec![TAC_PLUS_AUTHEN_STATUS_FAIL, 0, 0, 0, 0, 0];
                    obfuscate_body_md5(hdr.session_id, b"tac-sec", hdr.version, 2, &mut reply);
                    let rhdr = TacacsHeader {
                        version: hdr.version,
                        packet_type: TAC_PLUS_AUTHEN,
                        seq_no: 2,
                        flags: 0,
                        session_id: hdr.session_id,
                        length: reply.len() as u32,
                    };
                    let _ = tcp.write_all(&rhdr.encode()).await;
                    let _ = tcp.write_all(&reply).await;
                }
            }
        });

        // Secondary RADIUS would have accepted if contacted — must get 0 hits!
        let rad_sock = UdpSocket::bind("127.0.0.1:0").await.expect("udp");
        let rad_addr = rad_sock.local_addr().expect("addr");
        let radius_hits = Arc::new(AtomicUsize::new(0));
        let radius_hits_c = Arc::clone(&radius_hits);
        let rad_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while rad_sock.recv_from(&mut buf).await.is_ok() {
                radius_hits_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let tacacs = Arc::new(
            TacacsClient::try_new(TacacsConfig {
                servers: vec![TacacsServerConfig {
                    address: tacacs_addr,
                    tls: false,
                    server_name: None,
                    ca_file: None,
                    allow_legacy_md5: true,
                    secret: Some(SecretValue::from_secret_str("tac-sec").expect("sec")),
                }],
                timeout: Duration::from_secs(2),
                circuit_breaker: Duration::from_secs(5),
                authorization: false,
                service_name: "nos".to_owned(),
                group_attributes: Vec::new(),
                priv_lvl_mapping: BTreeMap::new(),
                group_mapping: BTreeMap::new(),
            })
            .expect("tacacs"),
        );

        let radius = Arc::new(
            RadiusClient::try_new(RadiusConfig {
                servers: vec![RadiusServerConfig {
                    address: rad_addr,
                    radsec_tls: false,
                    server_name: None,
                    ca_file: None,
                    secret: Some(SecretValue::from_secret_str("rad-sec").expect("sec")),
                }],
                timeout: Duration::from_secs(2),
                circuit_breaker: Duration::from_secs(5),
                require_message_authenticator: true,
                group_attributes: Vec::new(),
                vsa_specs: Vec::new(),
                group_mapping: BTreeMap::new(),
                nas_identifier: "nos".to_owned(),
            })
            .expect("radius"),
        );

        // Even with `FallbackPolicy::OnUnreachable` (the most permissive fallback), an explicit `Denied`
        // MUST stop immediately!
        let spy = Arc::new(SpyObserver::default());
        let composite = Arc::new(
            CompositeAuthenticator::try_new(
                CompositeConfig {
                    providers: vec![
                        ExternalPasswordProvider::Tacacs,
                        ExternalPasswordProvider::Radius,
                    ],
                    fallback_policy: FallbackPolicy::OnUnreachable,
                    local_break_glass_users: HashSet::from(["revoked_bob".to_owned()]),
                    max_concurrent_aaa: 16,
                },
                Arc::new(AaaCache::try_new(Duration::from_secs(60), 64).expect("cache")),
                None,
                Some(tacacs),
                Some(radius),
                local,
                Arc::clone(&spy) as Arc<dyn AaaObserver>,
            )
            .expect("composite"),
        );

        let c_clone = Arc::clone(&composite);
        let res = tokio::task::spawn_blocking(move || {
            c_clone.verify_password(
                "revoked_bob",
                "StaleLocalPassword123!",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Listener::Cli,
            )
        })
        .await
        .expect("join");
        assert!(
            res.is_err(),
            "Threat T4: explicit TACACS+ FAIL must never fall back to local password"
        );
        assert_eq!(tacacs_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            radius_hits.load(Ordering::SeqCst),
            0,
            "explicit TACACS+ FAIL must not try secondary RADIUS provider"
        );
        assert_eq!(
            *spy.events.lock().expect("lock"),
            vec![(AaaProviderKind::Tacacs, AaaOutcomeMetric::Denied)]
        );

        tac_task.abort();
        rad_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreachable_failover_break_glass_policies_and_sha256_cache_work_end_to_end() {
        let dir = TempDir::new();
        let local = build_local_authenticator(
            &dir,
            &[
                ("regular_local", "RegularPass123!"),
                ("breakglass_admin", "BreakGlass999!"),
            ],
        );

        // Dead TCP port for TACACS+ (bind and drop listener -> immediate ECONNREFUSED).
        let dead_tacacs = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().expect("addr")
        };

        // Live RADIUS UDP server for first half of the test, then aborted to test break-glass!
        let rad_sock = UdpSocket::bind("127.0.0.1:0").await.expect("udp");
        let rad_addr = rad_sock.local_addr().expect("addr");
        let rad_hits = Arc::new(AtomicUsize::new(0));
        let rad_hits_c = Arc::clone(&rad_hits);
        let rad_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = rad_sock.recv_from(&mut buf).await {
                rad_hits_c.fetch_add(1, Ordering::SeqCst);
                let req = &buf[..n];
                let id = req[1];
                let mut req_auth = [0u8; 16];
                req_auth.copy_from_slice(&req[4..20]);

                let mut resp = vec![RADIUS_CODE_ACCESS_ACCEPT, id, 0, 0];
                resp.extend_from_slice(&req_auth);
                let ma_off = resp.len() + 2;
                resp.push(RADIUS_ATTR_MESSAGE_AUTHENTICATOR);
                resp.push(18);
                resp.extend_from_slice(&[0u8; 16]);
                resp.push(RADIUS_ATTR_FILTER_ID);
                resp.push(2 + 10);
                resp.extend_from_slice(b"ing-reseau");
                let len = resp.len() as u16;
                resp[2..4].copy_from_slice(&len.to_be_bytes());
                let mac = hmac_md5(b"rad-sec", &resp);
                resp[ma_off..ma_off + 16].copy_from_slice(&mac);

                let mut ctx = md5::Context::new();
                ctx.consume(&resp[0..4]);
                ctx.consume(req_auth);
                ctx.consume(&resp[20..]);
                ctx.consume(b"rad-sec");
                let rauth = ctx.finalize().0;
                resp[4..20].copy_from_slice(&rauth);
                let _ = rad_sock.send_to(&resp, peer).await;
            }
        });

        let tacacs = Arc::new(
            TacacsClient::try_new(TacacsConfig {
                servers: vec![TacacsServerConfig {
                    address: dead_tacacs,
                    tls: false,
                    server_name: None,
                    ca_file: None,
                    allow_legacy_md5: true,
                    secret: Some(SecretValue::from_secret_str("tac-sec").expect("sec")),
                }],
                timeout: Duration::from_millis(200),
                circuit_breaker: Duration::from_secs(5),
                authorization: false,
                service_name: "nos".to_owned(),
                group_attributes: Vec::new(),
                priv_lvl_mapping: BTreeMap::new(),
                group_mapping: BTreeMap::new(),
            })
            .expect("tacacs"),
        );

        let radius = Arc::new(
            RadiusClient::try_new(RadiusConfig {
                servers: vec![RadiusServerConfig {
                    address: rad_addr,
                    radsec_tls: false,
                    server_name: None,
                    ca_file: None,
                    secret: Some(SecretValue::from_secret_str("rad-sec").expect("sec")),
                }],
                timeout: Duration::from_millis(200),
                circuit_breaker: Duration::ZERO,
                require_message_authenticator: true,
                group_attributes: vec!["filter-id".to_owned()],
                vsa_specs: Vec::new(),
                group_mapping: BTreeMap::new(),
                nas_identifier: "nos".to_owned(),
            })
            .expect("radius"),
        );

        let cache = Arc::new(AaaCache::try_new(Duration::from_secs(60), 64).expect("cache"));
        let spy = Arc::new(SpyObserver::default());
        let composite = Arc::new(
            CompositeAuthenticator::try_new(
                CompositeConfig {
                    providers: vec![
                        ExternalPasswordProvider::Tacacs,
                        ExternalPasswordProvider::Radius,
                    ],
                    fallback_policy: FallbackPolicy::BreakGlassOnly,
                    local_break_glass_users: HashSet::from(["breakglass_admin".to_owned()]),
                    max_concurrent_aaa: 16,
                },
                Arc::clone(&cache),
                None,
                Some(Arc::clone(&tacacs)),
                Some(Arc::clone(&radius)),
                Arc::clone(&local),
                Arc::clone(&spy) as Arc<dyn AaaObserver>,
            )
            .expect("composite"),
        );

        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // 1. TACACS+ unreachable -> fails over to RADIUS -> Authenticated + cached!
        let c1 = Arc::clone(&composite);
        let id1 = tokio::task::spawn_blocking(move || {
            c1.verify_password("neteng", "RadPass!", ip, Listener::Cli)
        })
        .await
        .expect("join")
        .expect("radius failover");
        assert_eq!(id1.external_groups(), &["ing-reseau".to_owned()]);
        assert_eq!(rad_hits.load(Ordering::SeqCst), 1);

        // 2. Repeat call hits SHA-256 `AaaCache` (`rad_hits` stays 1)!
        let c2 = Arc::clone(&composite);
        let id2 = tokio::task::spawn_blocking(move || {
            c2.verify_password("neteng", "RadPass!", ip, Listener::Netconf)
        })
        .await
        .expect("join")
        .expect("cache hit");
        assert_eq!(id2.listener, Listener::Netconf);
        assert_eq!(id2.external_groups(), &["ing-reseau".to_owned()]);
        assert_eq!(rad_hits.load(Ordering::SeqCst), 1);

        // 3. Shut down RADIUS too -> both external providers are now Unreachable!
        rad_task.abort();
        let _ = rad_task.await;
        cache.clear();

        // Non-breakglass user `"regular_local"` MUST be refused under `BreakGlassOnly`.
        let c3 = Arc::clone(&composite);
        let denied_regular = tokio::task::spawn_blocking(move || {
            c3.verify_password("regular_local", "RegularPass123!", ip, Listener::Cli)
        })
        .await
        .expect("join");
        assert!(denied_regular.is_err());

        // Configured `"breakglass_admin"` succeeds and records `AaaOutcomeMetric::BreakGlass`!
        let c4 = Arc::clone(&composite);
        let bg_id = tokio::task::spawn_blocking(move || {
            c4.verify_password("breakglass_admin", "BreakGlass999!", ip, Listener::Cli)
        })
        .await
        .expect("join")
        .expect("break-glass");
        assert_eq!(bg_id.name, "breakglass_admin");
        assert!(
            spy.events
                .lock()
                .expect("lock")
                .contains(&(AaaProviderKind::Local, AaaOutcomeMetric::BreakGlass))
        );

        // Under `FallbackPolicy::Never`, even `"breakglass_admin"` is refused!
        let never_comp = Arc::new(
            CompositeAuthenticator::try_new_without_observer(
                CompositeConfig {
                    providers: vec![ExternalPasswordProvider::Tacacs],
                    fallback_policy: FallbackPolicy::Never,
                    local_break_glass_users: HashSet::from(["breakglass_admin".to_owned()]),
                    max_concurrent_aaa: 8,
                },
                Arc::new(AaaCache::try_new(Duration::from_secs(60), 16).expect("cache")),
                None,
                Some(tacacs),
                None,
                local,
            )
            .expect("never composite"),
        );
        let c5 = Arc::clone(&never_comp);
        assert!(
            tokio::task::spawn_blocking(move || {
                c5.verify_password("breakglass_admin", "BreakGlass999!", ip, Listener::Cli)
            })
            .await
            .expect("join")
            .is_err()
        );
    }

    struct GroupAwareRestconfCore {
        schema: Arc<YangContext>,
        tree: DataTree,
        seen_identities: Mutex<Vec<Identity>>,
    }

    fn unexpected<T: Send + 'static>() -> FutureCore<'static, T> {
        Box::pin(async {
            Err(NorthError::Usage {
                message: "unexpected call".to_owned(),
            })
        })
    }

    impl Core for GroupAwareRestconfCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(&self.schema)
        }
        fn schema_device(
            &self,
            _device: &nos_store::engine::DeviceId,
        ) -> FutureCore<'_, Arc<YangContext>> {
            unexpected()
        }
        fn list_devices(&self) -> FutureCore<'_, Vec<nos_store::engine::DeviceId>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn read_config(
            &self,
            identity: &Identity,
            _datastore: Datastore,
            _target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            self.seen_identities
                .lock()
                .expect("lock")
                .push(identity.clone());
            let out = self.tree.clone();
            Box::pin(async move { Ok(Some(out)) })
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
            _i: &Identity,
            _m: Vec<nos_north::tls::NorthboundModification>,
        ) -> FutureCore<'_, nos_north::tls::NorthPlan> {
            unexpected()
        }
        fn prepare_candidate_plan(
            &self,
            _i: &Identity,
        ) -> FutureCore<'_, nos_north::tls::NorthPlan> {
            unexpected()
        }
        fn apply_plan(
            &self,
            _i: &Identity,
            _p: &nos_north::tls::NorthPlan,
            _o: &nos_north::tls::NorthCommitOptions,
        ) -> FutureCore<'_, nos_north::tls::NorthboundCommitResult> {
            unexpected()
        }
        fn modify_candidate(
            &self,
            _i: &Identity,
            _m: Vec<nos_north::tls::NorthboundModification>,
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
            unexpected()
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
            _d: Option<&nos_store::engine::DeviceId>,
            _e: nos_data::codec_json::OperationTree,
        ) -> FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            unexpected()
        }
        fn source_module(&self, _n: &str, _r: Option<&str>) -> FutureCore<'_, String> {
            unexpected()
        }
        fn history_log(
            &self,
            _i: &Identity,
            _l: usize,
        ) -> FutureCore<'_, Vec<nos_store::history_log::CommitSummary>> {
            unexpected()
        }
        fn authorize(
            &self,
            identity: &Identity,
            _action: AccessAction,
            _target: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            if identity.external_groups().iter().any(|g| g == "noc-n1") {
                Ok(())
            } else {
                Err(NorthError::Protocol {
                    error_type: ErrorType::Application,
                    label: ErrorLabel::AccessDenied,
                    path: None,
                    message: "access denied".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_https_server_accepts_oidc_bearer_and_advertises_bearer_challenge() {
        let dir = TempDir::new();

        // Generate server TLS cert/key dynamically with `rcgen`.
        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "NOS RESTCONF Test CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let ca_path = dir.write("ca.crt", ca_cert.pem().as_bytes(), 0o644);
        let issuer = Issuer::new(ca_params, ca_key);

        let srv_key = KeyPair::generate().expect("srv key");
        let mut srv_params = CertificateParams::new(Vec::<String>::new()).expect("srv params");
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        srv_params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().expect("dns")),
            SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ];
        srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).expect("srv cert");
        let cert_path = dir.write("srv.crt", srv_cert.pem().as_bytes(), 0o644);
        let key_path = dir.write("srv.cle", srv_key.serialize_pem().as_bytes(), 0o600);

        // Build OIDC verifier seeded with an Ed25519 JWK.
        let ed_key = Ed25519KeyPair::generate().expect("ed25519");
        let jwks = serde_json::to_vec(&json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": "idp-ed-1",
                "x": base64url_encode(ed_key.public_key().as_ref()),
            }]
        }))
        .expect("jwks");

        let mut mapping = BTreeMap::new();
        mapping.insert("sso-noc-read".to_owned(), "noc-n1".to_owned());
        let oidc = Arc::new(
            OidcVerifier::try_new(OidcConfig {
                issuer: "https://idp.operateur.internal".to_owned(),
                jwks_uri: "https://idp.operateur.internal/jwks".to_owned(),
                audience: "nos-restconf".to_owned(),
                ca_file: Some(ca_path.clone()),
                allowed_algorithms: vec![AllowedJwsAlg::EdDsa],
                username_claim: "preferred_username".to_owned(),
                groups_claims: vec!["groups".to_owned()],
                group_mapping: mapping,
                clock_skew_s: 30,
                http_timeout: Duration::from_secs(2),
                jwks_refresh: Duration::from_secs(300),
                jwks_unknown_kid_cooldown: Duration::from_secs(30),
            })
            .expect("oidc"),
        );
        oidc.seed_jwks_json(&jwks).expect("seed");

        let local = build_local_authenticator(&dir, &[("local-user", "local-pw")]);
        let composite = Arc::new(
            CompositeAuthenticator::try_new_without_observer(
                CompositeConfig::default(),
                Arc::new(AaaCache::try_new(Duration::from_secs(60), 32).expect("cache")),
                Some(oidc),
                None,
                None,
                local,
            )
            .expect("composite"),
        );

        let yang = r#"
        module ex-aaa {
          yang-version 1.1;
          namespace "urn:nos:test:aaa-rc";
          prefix ea;
          container box { leaf hostname { type string; } }
        }
    "#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .expect("yang")
                .compile()
                .expect("compile"),
        );
        let mut tree = DataTree::new(Arc::clone(&schema));
        tree.define_text(
            &DataPath::parse("/ex-aaa:box/hostname").expect("path"),
            "pe-paris-01",
        )
        .expect("define_text");
        let core = Arc::new(GroupAwareRestconfCore {
            schema,
            tree,
            seen_identities: Mutex::new(Vec::new()),
        });

        let ctx = Arc::new(ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            composite as Arc<dyn Authenticator>,
            ListenerLimits::default(),
        ));
        let server = start_https(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            &ConfigTls::new_value(cert_path, key_path),
            ctx,
        )
        .await
        .expect("start_https");
        let addr = server.local_address();

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_cert.der().as_ref().to_vec()))
            .expect("add root");
        let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));

        async fn raw_https_get(
            connector: &TlsConnector,
            addr: SocketAddr,
            auth_hdr: Option<&str>,
        ) -> String {
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let mut tls = connector
                .connect("localhost".try_into().expect("sni"), tcp)
                .await
                .expect("tls");
            let auth_line = auth_hdr
                .map(|h| format!("Authorization: {h}\r\n"))
                .unwrap_or_default();
            let req = format!(
                "GET /restconf/data/ex-aaa:box/hostname?content=config HTTP/1.1\r\nHost: localhost\r\nAccept: application/yang-data+json\r\n{auth_line}Connection: close\r\n\r\n"
            );
            tls.write_all(req.as_bytes()).await.expect("write");
            let mut out = Vec::new();
            tls.read_to_end(&mut out).await.expect("read");
            String::from_utf8_lossy(&out).into_owned()
        }

        // 1. Unauthenticated request receives `401` with `WWW-Authenticate: Bearer realm="RESTCONF", Basic realm="RESTCONF"`
        let unauth_resp = raw_https_get(&connector, addr, None).await;
        assert!(unauth_resp.starts_with("HTTP/1.1 401"), "{unauth_resp}");
        assert!(
            unauth_resp
                .to_ascii_lowercase()
                .contains("www-authenticate: bearer realm=\"restconf\", basic realm=\"restconf\""),
            "{unauth_resp}"
        );

        // 2. Valid EdDSA Bearer JWT with `sso-noc-read` -> 200 OK & `"pe-paris-01"`!
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("now")
            .as_secs();
        let hdr_b64 = base64url_encode(
            &serde_json::to_vec(&json!({"alg": "EdDSA", "typ": "JWT", "kid": "idp-ed-1"}))
                .expect("hdr"),
        );
        let pay_b64 = base64url_encode(
            &serde_json::to_vec(&json!({
                "iss": "https://idp.operateur.internal",
                "aud": "nos-restconf",
                "exp": now_sec + 120,
                "preferred_username": "sso_alice",
                "groups": ["sso-noc-read"],
            }))
            .expect("pay"),
        );
        let sig_b64 = base64url_encode(
            ed_key
                .sign(format!("{hdr_b64}.{pay_b64}").as_bytes())
                .as_ref(),
        );
        let jwt = format!("{hdr_b64}.{pay_b64}.{sig_b64}");

        let ok_resp = raw_https_get(&connector, addr, Some(&format!("Bearer {jwt}"))).await;
        assert!(ok_resp.starts_with("HTTP/1.1 200"), "{ok_resp}");
        assert!(ok_resp.contains("pe-paris-01"), "{ok_resp}");

        let seen_snapshot = core.seen_identities.lock().expect("lock").clone();
        assert_eq!(seen_snapshot.len(), 1);
        assert_eq!(seen_snapshot[0].name, "sso_alice");
        assert_eq!(seen_snapshot[0].method, Method::Bearer);
        assert_eq!(seen_snapshot[0].external_groups(), &["noc-n1".to_owned()]);

        // 3. Invalid Bearer token -> 401
        let bad_resp = raw_https_get(&connector, addr, Some("Bearer invalid.jwt.token")).await;
        assert!(bad_resp.starts_with("HTTP/1.1 401"), "{bad_resp}");

        server.stop().await;
    }
}
