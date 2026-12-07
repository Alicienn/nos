//! Integration and wire-protocol tests for `nos_north::aaa::tacacs` (`WP-F4-3`):
//! - TACACS+ over TLS 1.3 (RFC 9887, `TAC_PLUS_UNENCRYPTED_FLAG`)
//! - Opt-in legacy MD5 obfuscation (RFC 8907 §4.5)
//! - PAP `AUTHEN` + `AUTHOR` (`priv-lvl` & group attributes)
//! - Multi-server failover and per-server circuit breaker

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_north::aaa::tacacs::{
        TAC_PLUS_AUTHEN, TAC_PLUS_AUTHEN_STATUS_ERROR, TAC_PLUS_AUTHEN_STATUS_FAIL,
        TAC_PLUS_AUTHEN_STATUS_PASS, TAC_PLUS_AUTHOR, TAC_PLUS_AUTHOR_STATUS_FAIL,
        TAC_PLUS_AUTHOR_STATUS_PASS_ADD, TAC_PLUS_UNENCRYPTED_FLAG, TacacsClient, TacacsConfig,
        TacacsHeader, TacacsServerConfig, obfuscate_body_md5,
    };
    use nos_north::aaa::{ProviderOutcome, SecretValue};
    use nos_north::tls::{Listener, Method};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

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
                .join(format!("nos-aaa-tacacs-{}-{s}-{nanos}", std::process::id()));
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

    #[derive(Clone)]
    enum MockTacacsBehavior {
        AcceptWithAuthor {
            expected_user: String,
            expected_pass: String,
            attrs: Vec<String>,
        },
        AuthenError,
        AuthorFail {
            expected_user: String,
            expected_pass: String,
        },
        ForceUnencryptedDowngradeOnLegacy,
    }

    struct MockTacacsServer {
        addr: SocketAddr,
        ca_file: Option<PathBuf>,
        _dir: TempDir,
        connections: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockTacacsServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl MockTacacsServer {
        async fn start_tls13(behavior: MockTacacsBehavior) -> Self {
            let dir = TempDir::new();
            let ca_key = KeyPair::generate().expect("ca key");
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "NOS Test TACACS CA");
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
            let ca_file = dir.write("tacacs-ca.crt", ca_cert.pem().as_bytes(), 0o644);
            let issuer = Issuer::new(ca_params, ca_key);

            let srv_key = KeyPair::generate().expect("srv key");
            let mut srv_params = CertificateParams::new(Vec::<String>::new()).expect("srv params");
            srv_params
                .distinguished_name
                .push(DnType::CommonName, "ise.operateur.internal");
            srv_params.subject_alt_names = vec![
                SanType::DnsName("ise.operateur.internal".try_into().expect("dns")),
                SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
            ];
            srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let srv_cert = srv_params.signed_by(&srv_key, &issuer).expect("srv cert");

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(srv_cert.der().as_ref().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
                )
                .expect("single cert");
            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let connections = Arc::new(AtomicUsize::new(0));
            let conns_clone = Arc::clone(&connections);
            let task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    conns_clone.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    let behavior = behavior.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            handle_tacacs_conn(&mut tls, None, behavior).await;
                        }
                    });
                }
            });

            Self {
                addr,
                ca_file: Some(ca_file),
                _dir: dir,
                connections,
                task,
            }
        }

        async fn start_legacy_md5(secret: Vec<u8>, behavior: MockTacacsBehavior) -> Self {
            let dir = TempDir::new();
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let connections = Arc::new(AtomicUsize::new(0));
            let conns_clone = Arc::clone(&connections);
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut tcp, _)) = listener.accept().await else {
                        break;
                    };
                    conns_clone.fetch_add(1, Ordering::SeqCst);
                    let secret = secret.clone();
                    let behavior = behavior.clone();
                    tokio::spawn(async move {
                        handle_tacacs_conn(&mut tcp, Some(&secret), behavior).await;
                    });
                }
            });

            Self {
                addr,
                ca_file: None,
                _dir: dir,
                connections,
                task,
            }
        }
    }

    async fn handle_tacacs_conn<S>(
        stream: &mut S,
        legacy_secret: Option<&[u8]>,
        behavior: MockTacacsBehavior,
    ) where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut hdr_buf = [0u8; 12];
        if stream.read_exact(&mut hdr_buf).await.is_err() {
            return;
        }
        let hdr = TacacsHeader::decode(hdr_buf);
        let mut body = vec![0u8; hdr.length as usize];
        if stream.read_exact(&mut body).await.is_err() {
            return;
        }

        if let Some(secret) = legacy_secret {
            assert_eq!(
                hdr.flags & TAC_PLUS_UNENCRYPTED_FLAG,
                0,
                "legacy client must obfuscate body"
            );
            obfuscate_body_md5(hdr.session_id, secret, hdr.version, hdr.seq_no, &mut body);
        } else {
            assert_ne!(
                hdr.flags & TAC_PLUS_UNENCRYPTED_FLAG,
                0,
                "RFC 9887 TLS 1.3 client must set TAC_PLUS_UNENCRYPTED_FLAG"
            );
        }

        let (mut reply_body, force_unenc) = match (hdr.packet_type, &behavior) {
            (TAC_PLUS_AUTHEN, MockTacacsBehavior::AuthenError) => {
                (vec![TAC_PLUS_AUTHEN_STATUS_ERROR, 0, 0, 0, 0, 0], false)
            }
            (TAC_PLUS_AUTHEN, MockTacacsBehavior::ForceUnencryptedDowngradeOnLegacy) => {
                (vec![TAC_PLUS_AUTHEN_STATUS_PASS, 0, 0, 0, 0, 0], true)
            }
            (
                TAC_PLUS_AUTHEN,
                MockTacacsBehavior::AcceptWithAuthor {
                    expected_user,
                    expected_pass,
                    ..
                }
                | MockTacacsBehavior::AuthorFail {
                    expected_user,
                    expected_pass,
                },
            ) => {
                let u_len = usize::from(body[4]);
                let p_len = usize::from(body[5]);
                let r_len = usize::from(body[6]);
                let d_len = usize::from(body[7]);
                let user = std::str::from_utf8(&body[8..8 + u_len]).unwrap_or_default();
                let pass_start = 8 + u_len + p_len + r_len;
                let pass =
                    std::str::from_utf8(&body[pass_start..pass_start + d_len]).unwrap_or_default();
                let status = if user == expected_user && pass == expected_pass {
                    TAC_PLUS_AUTHEN_STATUS_PASS
                } else {
                    TAC_PLUS_AUTHEN_STATUS_FAIL
                };
                (vec![status, 0, 0, 0, 0, 0], false)
            }
            (TAC_PLUS_AUTHOR, MockTacacsBehavior::AcceptWithAuthor { attrs, .. }) => {
                let mut out = vec![
                    TAC_PLUS_AUTHOR_STATUS_PASS_ADD,
                    attrs.len() as u8,
                    0,
                    0,
                    0,
                    0,
                ];
                for a in attrs {
                    out.push(a.len() as u8);
                }
                for a in attrs {
                    out.extend_from_slice(a.as_bytes());
                }
                (out, false)
            }
            (TAC_PLUS_AUTHOR, MockTacacsBehavior::AuthorFail { .. }) => {
                (vec![TAC_PLUS_AUTHOR_STATUS_FAIL, 0, 0, 0, 0, 0], false)
            }
            _ => return,
        };

        let reply_flags = if force_unenc || legacy_secret.is_none() {
            TAC_PLUS_UNENCRYPTED_FLAG
        } else {
            if let Some(secret) = legacy_secret {
                obfuscate_body_md5(hdr.session_id, secret, hdr.version, 2, &mut reply_body);
            }
            0
        };
        let reply_hdr = TacacsHeader {
            version: hdr.version,
            packet_type: hdr.packet_type,
            seq_no: 2,
            flags: reply_flags,
            session_id: hdr.session_id,
            length: reply_body.len() as u32,
        };
        let _ = stream.write_all(&reply_hdr.encode()).await;
        let _ = stream.write_all(&reply_body).await;
        let _ = stream.flush().await;
    }

    #[test]
    fn rfc8907_md5_obfuscation_roundtrips_multi_block_and_enforces_opt_in() {
        let original = b"multi-block-tacacs-pap-payload-longer-than-16-bytes-for-rfc8907".to_vec();
        let mut buf = original.clone();
        obfuscate_body_md5(0xDEAD_BEEF, b"shared-tacacs-key", 0xc1, 1, &mut buf);
        assert_ne!(buf, original);

        // Wrong seq_no must NOT recover the plaintext.
        let mut wrong = buf.clone();
        obfuscate_body_md5(0xDEAD_BEEF, b"shared-tacacs-key", 0xc1, 2, &mut wrong);
        assert_ne!(wrong, original);

        // Matching parameters recover the exact plaintext.
        obfuscate_body_md5(0xDEAD_BEEF, b"shared-tacacs-key", 0xc1, 1, &mut buf);
        assert_eq!(buf, original);

        // `tls: false` without `allow_legacy_md5: true` must be rejected!
        let bad_srv = TacacsServerConfig {
            address: "127.0.0.1:49".parse().expect("addr"),
            tls: false,
            server_name: None,
            ca_file: None,
            allow_legacy_md5: false,
            secret: Some(SecretValue::from_secret_str("sec").expect("sec")),
        };
        assert!(bad_srv.validate().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tacacs_tls13_rfc9887_authenticates_authorizes_and_stops_immediately_on_fail() {
        let primary = MockTacacsServer::start_tls13(MockTacacsBehavior::AcceptWithAuthor {
            expected_user: "eng_paris".to_owned(),
            expected_pass: "S3cure#Pass!".to_owned(),
            attrs: vec![
                "priv-lvl=10".to_owned(),
                "nos-groups=netops-ro".to_owned(),
                "roles*netops-super".to_owned(),
            ],
        })
        .await;
        let backup = MockTacacsServer::start_legacy_md5(
            b"backup-secret".to_vec(),
            MockTacacsBehavior::AcceptWithAuthor {
                expected_user: "eng_paris".to_owned(),
                expected_pass: "wrong-password".to_owned(),
                attrs: vec!["priv-lvl=15".to_owned()],
            },
        )
        .await;

        let mut priv_map = BTreeMap::new();
        priv_map.insert("10".to_owned(), "ing-reseau".to_owned());
        priv_map.insert("15".to_owned(), "admins".to_owned());

        let mut grp_map = BTreeMap::new();
        grp_map.insert("netops-ro".to_owned(), "noc-n1".to_owned());
        grp_map.insert("netops-super".to_owned(), "admins".to_owned());

        let cfg = TacacsConfig {
            servers: vec![
                TacacsServerConfig {
                    address: primary.addr,
                    tls: true,
                    server_name: Some("ise.operateur.internal".to_owned()),
                    ca_file: primary.ca_file.clone(),
                    allow_legacy_md5: false,
                    secret: None,
                },
                TacacsServerConfig {
                    address: backup.addr,
                    tls: false,
                    server_name: None,
                    ca_file: None,
                    allow_legacy_md5: true,
                    secret: Some(SecretValue::from_secret_str("backup-secret").expect("secret")),
                },
            ],
            timeout: Duration::from_secs(3),
            circuit_breaker: Duration::from_secs(5),
            authorization: true,
            service_name: "nos".to_owned(),
            group_attributes: vec!["nos-groups".to_owned(), "roles".to_owned()],
            priv_lvl_mapping: priv_map,
            group_mapping: grp_map,
        };

        let client = TacacsClient::try_new(cfg).expect("tacacs client");
        let ip = IpAddr::from([10, 20, 30, 40]);

        // 1. Valid credentials -> `Authenticated` with mapped groups (`noc-n1`, `admins`, `ing-reseau`)
        let ok_out = client
            .authenticate("eng_paris", "S3cure#Pass!", ip, Listener::Cli)
            .await;
        match ok_out {
            ProviderOutcome::Authenticated { identity, .. } => {
                assert_eq!(identity.name, "eng_paris");
                assert_eq!(identity.method, Method::Password);
                assert_eq!(
                    identity.external_groups(),
                    &[
                        "noc-n1".to_owned(),
                        "admins".to_owned(),
                        "ing-reseau".to_owned()
                    ]
                );
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }
        assert_eq!(
            backup.connections.load(Ordering::SeqCst),
            0,
            "backup server must not be contacted when primary succeeds"
        );

        // 2. Explicit wrong password on primary -> `Denied` immediately, zero failover to backup!
        let denied = client
            .authenticate("eng_paris", "wrong-password", ip, Listener::Cli)
            .await;
        assert!(matches!(denied, ProviderOutcome::Denied { .. }));
        assert_eq!(
            backup.connections.load(Ordering::SeqCst),
            0,
            "explicit TACACS+ FAIL must NEVER fail over to backup server"
        );

        // 3. `AUTHOR FAIL` -> `Denied`
        let author_deny_srv = MockTacacsServer::start_tls13(MockTacacsBehavior::AuthorFail {
            expected_user: "bob".to_owned(),
            expected_pass: "pw".to_owned(),
        })
        .await;
        let deny_client = TacacsClient::try_new(TacacsConfig {
            servers: vec![TacacsServerConfig {
                address: author_deny_srv.addr,
                tls: true,
                server_name: Some("ise.operateur.internal".to_owned()),
                ca_file: author_deny_srv.ca_file.clone(),
                allow_legacy_md5: false,
                secret: None,
            }],
            timeout: Duration::from_secs(3),
            circuit_breaker: Duration::from_secs(5),
            authorization: true,
            service_name: "nos".to_owned(),
            group_attributes: Vec::new(),
            priv_lvl_mapping: BTreeMap::new(),
            group_mapping: BTreeMap::new(),
        })
        .expect("client");
        assert!(matches!(
            deny_client
                .authenticate("bob", "pw", ip, Listener::Netconf)
                .await,
            ProviderOutcome::Denied { .. }
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tacacs_failover_trips_circuit_breaker_and_rejects_unencrypted_legacy_downgrade() {
        let broken_primary = MockTacacsServer::start_legacy_md5(
            b"pri-secret".to_vec(),
            MockTacacsBehavior::AuthenError,
        )
        .await;
        let healthy_secondary = MockTacacsServer::start_legacy_md5(
            b"sec-secret".to_vec(),
            MockTacacsBehavior::AcceptWithAuthor {
                expected_user: "alice".to_owned(),
                expected_pass: "pass123".to_owned(),
                attrs: vec!["nos-groups=noc-n1".to_owned()],
            },
        )
        .await;

        let client = TacacsClient::try_new(TacacsConfig {
            servers: vec![
                TacacsServerConfig {
                    address: broken_primary.addr,
                    tls: false,
                    server_name: None,
                    ca_file: None,
                    allow_legacy_md5: true,
                    secret: Some(SecretValue::from_secret_str("pri-secret").expect("sec")),
                },
                TacacsServerConfig {
                    address: healthy_secondary.addr,
                    tls: false,
                    server_name: None,
                    ca_file: None,
                    allow_legacy_md5: true,
                    secret: Some(SecretValue::from_secret_str("sec-secret").expect("sec")),
                },
            ],
            timeout: Duration::from_secs(2),
            circuit_breaker: Duration::from_secs(10),
            authorization: true,
            service_name: "nos".to_owned(),
            group_attributes: vec!["nos-groups".to_owned()],
            priv_lvl_mapping: BTreeMap::new(),
            group_mapping: BTreeMap::new(),
        })
        .expect("client");

        let ip = IpAddr::from([127, 0, 0, 1]);
        // 1st call: hits broken primary (1 conn), trips its circuit breaker, fails over to secondary (2 conns: authen+author).
        let out1 = client
            .authenticate("alice", "pass123", ip, Listener::Cli)
            .await;
        assert!(matches!(out1, ProviderOutcome::Authenticated { .. }));
        assert_eq!(broken_primary.connections.load(Ordering::SeqCst), 1);
        assert_eq!(healthy_secondary.connections.load(Ordering::SeqCst), 2);

        // 2nd call within circuit-breaker window: skips broken primary directly (`connections` stays 1)!
        let out2 = client
            .authenticate("alice", "pass123", ip, Listener::Cli)
            .await;
        assert!(matches!(out2, ProviderOutcome::Authenticated { .. }));
        assert_eq!(
            broken_primary.connections.load(Ordering::SeqCst),
            1,
            "circuit breaker must skip broken primary during quarantine"
        );

        // Legacy downgrade attack (`TAC_PLUS_UNENCRYPTED_FLAG` sent on plain TCP) -> rejected (`Unreachable`)!
        let downgrade_srv = MockTacacsServer::start_legacy_md5(
            b"sec".to_vec(),
            MockTacacsBehavior::ForceUnencryptedDowngradeOnLegacy,
        )
        .await;
        let downgrade_client = TacacsClient::try_new(TacacsConfig {
            servers: vec![TacacsServerConfig {
                address: downgrade_srv.addr,
                tls: false,
                server_name: None,
                ca_file: None,
                allow_legacy_md5: true,
                secret: Some(SecretValue::from_secret_str("sec").expect("sec")),
            }],
            timeout: Duration::from_secs(2),
            circuit_breaker: Duration::from_secs(5),
            authorization: false,
            service_name: "nos".to_owned(),
            group_attributes: Vec::new(),
            priv_lvl_mapping: BTreeMap::new(),
            group_mapping: BTreeMap::new(),
        })
        .expect("client");
        assert!(matches!(
            downgrade_client
                .authenticate("alice", "pass123", ip, Listener::Cli)
                .await,
            ProviderOutcome::Unreachable { .. }
        ));
    }
}
