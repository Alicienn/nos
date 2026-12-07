//! Integration and security tests for `nos_north::aaa::radius` (`WP-F4-3`):
//! - RFC 2104 / RFC 2202 official HMAC-MD5 vectors
//! - RFC 2865 UDP PAP multi-block password encryption
//! - RFC 3579 mandatory constant-time `Message-Authenticator` (Blast-RADIUS CVE-2024-3596 defense)
//! - RFC 6614 RadSec over TLS 1.3 and `Filter-Id` / `Class` / VSA extraction

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_north::aaa::radius::{
        RADIUS_ATTR_CLASS, RADIUS_ATTR_FILTER_ID, RADIUS_ATTR_MESSAGE_AUTHENTICATOR,
        RADIUS_ATTR_USER_NAME, RADIUS_ATTR_USER_PASSWORD, RADIUS_ATTR_VENDOR_SPECIFIC,
        RADIUS_CODE_ACCESS_ACCEPT, RADIUS_CODE_ACCESS_REJECT, RadiusClient, RadiusConfig,
        RadiusServerConfig, RadiusVsaSpec, hmac_md5,
    };
    use nos_north::aaa::{ProviderOutcome, SecretValue};
    use nos_north::tls::{Listener, Method};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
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
                .join(format!("nos-aaa-radius-{}-{s}-{nanos}", std::process::id()));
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

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Decrypts an RFC 2865 §5.2 PAP `User-Password` attribute on the mock server side.
    fn decode_pap_password(cipher: &[u8], secret: &[u8], req_auth: &[u8; 16]) -> String {
        let mut prev = *req_auth;
        let mut plain = Vec::with_capacity(cipher.len());
        for block in cipher.chunks(16) {
            let mut ctx = md5::Context::new();
            ctx.consume(secret);
            ctx.consume(prev);
            let pad = ctx.finalize().0;
            for (&c, &m) in block.iter().zip(pad.iter()) {
                plain.push(c ^ m);
            }
            prev.copy_from_slice(block);
        }
        while plain.last() == Some(&0) {
            plain.pop();
        }
        String::from_utf8(plain).unwrap_or_default()
    }

    #[derive(Clone)]
    enum MockRadiusMode {
        Normal {
            expected_user: String,
            expected_pass: String,
            attrs: Vec<(u8, Vec<u8>)>,
        },
        /// Simulates CVE-2024-3596 Blast-RADIUS: valid MD5 Response Authenticator, but NO Attr 80!
        BlastRadiusMissingMsgAuth,
        /// Tampered 1-bit flip in `Message-Authenticator` while recalculating MD5 Response Authenticator.
        CorruptedMsgAuth,
    }

    fn build_mock_radius_reply(req: &[u8], secret: &[u8], mode: &MockRadiusMode) -> Vec<u8> {
        assert_eq!(req[0], 1, "expected Access-Request");
        let id = req[1];
        let mut req_auth = [0u8; 16];
        req_auth.copy_from_slice(&req[4..20]);

        // Verify client always included a valid RFC 3579 `Message-Authenticator` in `Access-Request`!
        let mut cursor = &req[20..];
        let mut user = String::new();
        let mut pass = String::new();
        let mut req_msg_auth_offset = None;
        let mut req_msg_auth = [0u8; 16];
        while let Some((&t, after_t)) = cursor.split_first() {
            let (&l, after_l) = after_t.split_first().expect("tlv len");
            let vlen = usize::from(l) - 2;
            let (val, rest) = after_l.split_at(vlen);
            let val_offset = req.len() - rest.len() - vlen;
            match t {
                RADIUS_ATTR_USER_NAME => user = String::from_utf8_lossy(val).into_owned(),
                RADIUS_ATTR_USER_PASSWORD => pass = decode_pap_password(val, secret, &req_auth),
                RADIUS_ATTR_MESSAGE_AUTHENTICATOR => {
                    req_msg_auth_offset = Some(val_offset);
                    req_msg_auth.copy_from_slice(val);
                }
                _ => {}
            }
            cursor = rest;
        }
        let ma_off = req_msg_auth_offset.expect("client MUST send Message-Authenticator");
        let mut req_copy = req.to_vec();
        req_copy[ma_off..ma_off + 16].fill(0);
        assert_eq!(
            hmac_md5(secret, &req_copy),
            req_msg_auth,
            "client Access-Request Message-Authenticator invalid"
        );

        let (code, extra_attrs, include_msg_auth, corrupt_msg_auth) = match mode {
            MockRadiusMode::Normal {
                expected_user,
                expected_pass,
                attrs,
            } => {
                if &user == expected_user && &pass == expected_pass {
                    (RADIUS_CODE_ACCESS_ACCEPT, attrs.clone(), true, false)
                } else {
                    (RADIUS_CODE_ACCESS_REJECT, Vec::new(), true, false)
                }
            }
            MockRadiusMode::BlastRadiusMissingMsgAuth => {
                (RADIUS_CODE_ACCESS_ACCEPT, Vec::new(), false, false)
            }
            MockRadiusMode::CorruptedMsgAuth => (RADIUS_CODE_ACCESS_ACCEPT, Vec::new(), true, true),
        };

        let mut resp = Vec::new();
        resp.push(code);
        resp.push(id);
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&req_auth); // temporary RequestAuth for HMAC-MD5 & ResponseAuth

        let mut resp_ma_off = None;
        if include_msg_auth {
            resp_ma_off = Some(resp.len() + 2);
            resp.push(RADIUS_ATTR_MESSAGE_AUTHENTICATOR);
            resp.push(18);
            resp.extend_from_slice(&[0u8; 16]);
        }
        for (t, v) in extra_attrs {
            resp.push(t);
            resp.push((v.len() + 2) as u8);
            resp.extend_from_slice(&v);
        }
        let total_len = resp.len() as u16;
        resp[2..4].copy_from_slice(&total_len.to_be_bytes());

        if let Some(off) = resp_ma_off {
            let mut mac = hmac_md5(secret, &resp);
            if corrupt_msg_auth {
                mac[0] ^= 0x80;
            }
            resp[off..off + 16].copy_from_slice(&mac);
        }

        // Compute RFC 2865 Response Authenticator `MD5(Code || ID || Length || RequestAuth || Attrs || Secret)`
        let mut ctx = md5::Context::new();
        ctx.consume(&resp[0..4]);
        ctx.consume(req_auth);
        ctx.consume(&resp[20..]);
        ctx.consume(secret);
        let resp_auth = ctx.finalize().0;
        resp[4..20].copy_from_slice(&resp_auth);
        resp
    }

    struct MockUdpRadius {
        addr: SocketAddr,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockUdpRadius {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl MockUdpRadius {
        async fn start(secret: Vec<u8>, mode: MockRadiusMode) -> Self {
            let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
            let addr = sock.local_addr().expect("local_addr");
            let task = tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    let reply = build_mock_radius_reply(&buf[..n], &secret, &mode);
                    let _ = sock.send_to(&reply, peer).await;
                }
            });
            Self { addr, task }
        }
    }

    struct MockRadSecServer {
        addr: SocketAddr,
        ca_file: PathBuf,
        _dir: TempDir,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockRadSecServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl MockRadSecServer {
        async fn start(mode: MockRadiusMode) -> Self {
            let dir = TempDir::new();
            let ca_key = KeyPair::generate().expect("ca key");
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "NOS Test RadSec CA");
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
            let ca_file = dir.write("radsec-ca.crt", ca_cert.pem().as_bytes(), 0o644);
            let issuer = Issuer::new(ca_params, ca_key);

            let srv_key = KeyPair::generate().expect("srv key");
            let mut srv_params = CertificateParams::new(Vec::<String>::new()).expect("srv params");
            srv_params
                .distinguished_name
                .push(DnType::CommonName, "radsec.operateur.internal");
            srv_params.subject_alt_names = vec![
                SanType::DnsName("radsec.operateur.internal".try_into().expect("dns")),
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
            let task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let mode = mode.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut hdr = [0u8; 4];
                        if tls.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
                        let mut pkt = vec![0u8; len];
                        pkt[..4].copy_from_slice(&hdr);
                        if tls.read_exact(&mut pkt[4..]).await.is_err() {
                            return;
                        }
                        // RFC 6614 §2.3 default shared secret is `"radsec"`.
                        let reply = build_mock_radius_reply(&pkt, b"radsec", &mode);
                        let _ = tls.write_all(&reply).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });

            Self {
                addr,
                ca_file,
                _dir: dir,
                task,
            }
        }
    }

    #[test]
    fn hmac_md5_matches_official_rfc2104_and_rfc2202_test_vectors() {
        // Test Case 1 (RFC 2104 / RFC 2202)
        assert_eq!(
            hex_encode(&hmac_md5(&[0x0b; 16], b"Hi There")),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        // Test Case 2
        assert_eq!(
            hex_encode(&hmac_md5(b"Jefe", b"what do ya want for nothing?")),
            "750c783e6ab0b503eaa86e310a5db738"
        );
        // Test Case 6 (80-byte key > 64-byte MD5 block size)
        assert_eq!(
            hex_encode(&hmac_md5(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn radius_udp_verifies_multi_block_pap_extracts_vsa_and_mitigates_blast_radius() {
        let secret_bytes = b"Radius-Shared-Secret-2026!".to_vec();
        let long_password = "MultiBlock#Password#LongerThan16Bytes!";

        // Cisco VSA (Vendor-Id = 9, Vendor-Type = 1, `"nos-groups=netops-super"`)
        let avpair = b"nos-groups=netops-super";
        let mut vsa = Vec::new();
        vsa.extend_from_slice(&9u32.to_be_bytes());
        vsa.push(1);
        vsa.push((avpair.len() + 2) as u8);
        vsa.extend_from_slice(avpair);

        let srv = MockUdpRadius::start(
            secret_bytes.clone(),
            MockRadiusMode::Normal {
                expected_user: "noc_lyon".to_owned(),
                expected_pass: long_password.to_owned(),
                attrs: vec![
                    (RADIUS_ATTR_FILTER_ID, b"netops-ro".to_vec()),
                    (RADIUS_ATTR_CLASS, b"roles=netops-rw".to_vec()),
                    (RADIUS_ATTR_VENDOR_SPECIFIC, vsa),
                ],
            },
        )
        .await;

        let mut mapping = BTreeMap::new();
        mapping.insert("netops-ro".to_owned(), "noc-n1".to_owned());
        mapping.insert("netops-rw".to_owned(), "ing-reseau".to_owned());
        mapping.insert("netops-super".to_owned(), "admins".to_owned());

        let client = RadiusClient::try_new(RadiusConfig {
            servers: vec![RadiusServerConfig {
                address: srv.addr,
                radsec_tls: false,
                server_name: None,
                ca_file: None,
                secret: Some(SecretValue::from_bytes(secret_bytes.clone()).expect("secret")),
            }],
            timeout: Duration::from_secs(2),
            circuit_breaker: Duration::from_secs(5),
            require_message_authenticator: true,
            group_attributes: vec!["filter-id".to_owned(), "class".to_owned(), "vsa".to_owned()],
            vsa_specs: vec![RadiusVsaSpec {
                vendor_id: 9,
                vendor_type: 1,
            }],
            group_mapping: mapping,
            nas_identifier: "nos-core-01".to_owned(),
        })
        .expect("radius client");

        let ip = IpAddr::from([10, 0, 50, 9]);
        let ok_out = client
            .authenticate("noc_lyon", long_password, ip, Listener::Cli)
            .await;
        match ok_out {
            ProviderOutcome::Authenticated { identity, .. } => {
                assert_eq!(identity.name, "noc_lyon");
                assert_eq!(identity.method, Method::Password);
                assert_eq!(
                    identity.external_groups(),
                    &[
                        "noc-n1".to_owned(),
                        "ing-reseau".to_owned(),
                        "admins".to_owned()
                    ]
                );
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }

        // Wrong password -> `Access-Reject` -> `ProviderOutcome::Denied`
        let rejected = client
            .authenticate("noc_lyon", "bad-pass", ip, Listener::Cli)
            .await;
        assert!(matches!(rejected, ProviderOutcome::Denied { .. }));

        // Blast-RADIUS CVE-2024-3596: forged `Access-Accept` missing `Message-Authenticator` MUST fail!
        let blast_srv = MockUdpRadius::start(
            secret_bytes.clone(),
            MockRadiusMode::BlastRadiusMissingMsgAuth,
        )
        .await;
        let blast_client = RadiusClient::try_new(RadiusConfig {
            servers: vec![RadiusServerConfig {
                address: blast_srv.addr,
                radsec_tls: false,
                server_name: None,
                ca_file: None,
                secret: Some(SecretValue::from_bytes(secret_bytes.clone()).expect("secret")),
            }],
            timeout: Duration::from_secs(2),
            circuit_breaker: Duration::from_secs(5),
            require_message_authenticator: true,
            group_attributes: vec!["filter-id".to_owned()],
            vsa_specs: Vec::new(),
            group_mapping: BTreeMap::new(),
            nas_identifier: "nos".to_owned(),
        })
        .expect("blast client");
        assert!(
            matches!(
                blast_client
                    .authenticate("noc_lyon", long_password, ip, Listener::Cli)
                    .await,
                ProviderOutcome::Unreachable { .. }
            ),
            "Blast-RADIUS response without Message-Authenticator must be rejected"
        );

        // Corrupted `Message-Authenticator` -> rejected!
        let corrupt_srv =
            MockUdpRadius::start(secret_bytes.clone(), MockRadiusMode::CorruptedMsgAuth).await;
        let corrupt_client = RadiusClient::try_new(RadiusConfig {
            servers: vec![RadiusServerConfig {
                address: corrupt_srv.addr,
                radsec_tls: false,
                server_name: None,
                ca_file: None,
                secret: Some(SecretValue::from_bytes(secret_bytes).expect("secret")),
            }],
            timeout: Duration::from_secs(2),
            circuit_breaker: Duration::from_secs(5),
            require_message_authenticator: true,
            group_attributes: vec!["filter-id".to_owned()],
            vsa_specs: Vec::new(),
            group_mapping: BTreeMap::new(),
            nas_identifier: "nos".to_owned(),
        })
        .expect("corrupt client");
        assert!(matches!(
            corrupt_client
                .authenticate("noc_lyon", long_password, ip, Listener::Cli)
                .await,
            ProviderOutcome::Unreachable { .. }
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn radsec_tls13_rfc6614_and_udp_failover_succeed() {
        // Bind and immediately drop a UDP socket to obtain an unlistening loopback UDP port that times out.
        let dead_udp_addr = {
            let tmp = std::net::UdpSocket::bind("127.0.0.1:0").expect("ephemeral udp");
            tmp.local_addr().expect("addr")
        };

        let radsec = MockRadSecServer::start(MockRadiusMode::Normal {
            expected_user: "radsec_admin".to_owned(),
            expected_pass: "RadSec#TLS13!".to_owned(),
            attrs: vec![(RADIUS_ATTR_FILTER_ID, b"admins".to_vec())],
        })
        .await;

        let client = RadiusClient::try_new(RadiusConfig {
            servers: vec![
                RadiusServerConfig {
                    address: dead_udp_addr,
                    radsec_tls: false,
                    server_name: None,
                    ca_file: None,
                    secret: Some(SecretValue::from_secret_str("dead-secret").expect("secret")),
                },
                RadiusServerConfig {
                    address: radsec.addr,
                    radsec_tls: true,
                    server_name: Some("radsec.operateur.internal".to_owned()),
                    ca_file: Some(radsec.ca_file.clone()),
                    secret: None,
                },
            ],
            timeout: Duration::from_millis(250),
            circuit_breaker: Duration::from_secs(5),
            require_message_authenticator: true,
            group_attributes: vec!["filter-id".to_owned()],
            vsa_specs: Vec::new(),
            group_mapping: BTreeMap::new(),
            nas_identifier: "nos".to_owned(),
        })
        .expect("radsec client");

        let ip = IpAddr::from([127, 0, 0, 1]);
        let outcome = client
            .authenticate("radsec_admin", "RadSec#TLS13!", ip, Listener::Netconf)
            .await;
        match outcome {
            ProviderOutcome::Authenticated { identity, .. } => {
                assert_eq!(identity.name, "radsec_admin");
                assert_eq!(identity.external_groups(), &["admins".to_owned()]);
            }
            other => panic!("expected RadSec failover success, got {other:?}"),
        }
    }
}
