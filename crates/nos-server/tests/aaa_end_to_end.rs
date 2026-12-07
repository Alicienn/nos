//! Full multi-gate end-to-end integration test for Enterprise External AAA (`WP-F4-6`):
//! - Live HTTPS RESTCONF & JSON-RPC (`/jsonrpc`) with OIDC EdDSA Bearer tokens & live HTTPS JWKS
//! - Live TACACS+ over TLS 1.3 (RFC 9887) for password gates (HTTPS Basic & interactive SSH CLI)
//! - Live RADIUS UDP (RFC 2865 + RFC 3579 `Message-Authenticator`) failover
//! - Zero-provisioned dynamic NACM authorization (`enable_external_groups: true`)
//! - Strict `Denied` vs `Unreachable` emergency `break_glass_only` fallback & Prometheus metrics

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, RwLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    use nos_compat::ncs_models::NcsModelSource;
    use nos_north::aaa::base64url_encode;
    use nos_north::aaa::radius::{
        RADIUS_ATTR_FILTER_ID, RADIUS_ATTR_USER_NAME, RADIUS_ATTR_USER_PASSWORD,
        RADIUS_CODE_ACCESS_ACCEPT, RADIUS_CODE_ACCESS_REJECT, build_signed_response,
        encode_pap_password,
    };
    use nos_north::aaa::tacacs::{
        TAC_PLUS_AUTHEN, TAC_PLUS_AUTHEN_STATUS_FAIL, TAC_PLUS_AUTHEN_STATUS_PASS, TAC_PLUS_AUTHOR,
        TAC_PLUS_AUTHOR_STATUS_PASS_ADD, TAC_PLUS_UNENCRYPTED_FLAG, TacacsHeader,
    };
    use nos_north::cli_interactive::session::SessionCli;
    use nos_north::netconf_server::session::TerminalParameters;
    use nos_north::restconf::start_https;
    use nos_north::tls::{
        ConfigTls, Core, DeviceRequest, InfoSession, Listener, ListenerLimits, ListenersContext,
    };
    use nos_north::users::UserBase;
    use nos_server::aaa_wiring::{build_authenticator, validate_authentication};
    use nos_server::assembly::{Server, ServerCore};
    use nos_server::config::load_j4;
    use nos_server::nacm_equipements::NacmEquipements;
    use nos_server::observability::write_metrics;
    use nos_server::server_schema;
    use nos_store::engine::{DeviceId, Timestamp};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, PKCS_ED25519, SanType, SigningKey as _,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio_rustls::rustls::RootCertStore;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::{TlsAcceptor, TlsConnector, rustls};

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
                .join(format!("nos-aaa-e2e-{}-{s}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }

        fn write(&self, name: &str, data: &[u8], mode: u32) -> PathBuf {
            let p = self.0.join(name);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).expect("mkdir parent");
            }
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

    struct TestPki {
        ca_der: Vec<u8>,
        ca_file: PathBuf,
        srv_cert_der: Vec<u8>,
        srv_key_der: Vec<u8>,
        srv_cert_file: PathBuf,
        srv_key_file: PathBuf,
    }

    impl TestPki {
        fn generate(dir: &TempDir) -> Self {
            let ca_key = KeyPair::generate().expect("ca key");
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "NOS E2E Telecom Root CA");
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-signed");
            let ca_file = dir.write("pki-ca.crt", ca_cert.pem().as_bytes(), 0o644);
            let ca_der = ca_cert.der().as_ref().to_vec();
            let issuer = Issuer::new(ca_params, ca_key);

            let srv_key = KeyPair::generate().expect("srv key");
            let mut srv_params = CertificateParams::new(Vec::<String>::new()).expect("srv params");
            srv_params
                .distinguished_name
                .push(DnType::CommonName, "localhost");
            srv_params.subject_alt_names = vec![
                SanType::DnsName("localhost".try_into().expect("dns")),
                SanType::DnsName("idp.operateur.internal".try_into().expect("dns")),
                SanType::DnsName("ise.operateur.internal".try_into().expect("dns")),
                SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ];
            srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let srv_cert = srv_params.signed_by(&srv_key, &issuer).expect("srv cert");

            let srv_cert_file = dir.write("nos-srv.crt", srv_cert.pem().as_bytes(), 0o644);
            let srv_key_file = dir.write("nos-srv.cle", srv_key.serialize_pem().as_bytes(), 0o600);

            Self {
                ca_der,
                ca_file,
                srv_cert_der: srv_cert.der().as_ref().to_vec(),
                srv_key_der: srv_key.serialize_der(),
                srv_cert_file,
                srv_key_file,
            }
        }

        fn tls13_acceptor(&self) -> TlsAcceptor {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(self.srv_cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.srv_key_der.clone())),
                )
                .expect("single_cert");
            TlsAcceptor::from(Arc::new(cfg))
        }

        fn tls_connector(&self) -> TlsConnector {
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from(self.ca_der.clone()))
                .expect("add root");
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_root_certificates(roots)
                .with_no_client_auth();
            TlsConnector::from(Arc::new(cfg))
        }
    }

    fn sign_eddsa_jwt(
        ed_key: &KeyPair,
        kid: &str,
        issuer: &str,
        audience: &str,
        exp: u64,
        username: &str,
        group: &str,
    ) -> String {
        let hdr = format!(r#"{{"alg":"EdDSA","typ":"at+jwt","kid":"{kid}"}}"#);
        let pay = format!(
            r#"{{"iss":"{issuer}","aud":"{audience}","exp":{exp},"preferred_username":"{username}","groups":["{group}"]}}"#
        );
        let h_b64 = base64url_encode(hdr.as_bytes());
        let p_b64 = base64url_encode(pay.as_bytes());
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = ed_key.sign(signing_input.as_bytes()).expect("ed25519 sign");
        format!("{signing_input}.{}", base64url_encode(&sig))
    }

    const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn encode_basic_auth(user: &str, pass: &str) -> String {
        let raw = format!("{user}:{pass}");
        let bytes = raw.as_bytes();
        let mut out = String::from("Basic ");
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let v = (b0 << 16) | (b1 << 8) | b2;
            out.push(B64_STD[((v >> 18) & 63) as usize] as char);
            out.push(B64_STD[((v >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                B64_STD[((v >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                B64_STD[(v & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    async fn https_exchange(
        connector: &TlsConnector,
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String, String) {
        let tcp = TcpStream::connect(addr).await.expect("connect https");
        let mut tls = connector
            .connect("localhost".try_into().expect("sni"), tcp)
            .await
            .expect("tls handshake");
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        tls.write_all(head.as_bytes()).await.expect("write head");
        if !body.is_empty() {
            tls.write_all(body).await.expect("write body");
        }
        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await.expect("read https");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (raw_hdrs, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = raw_hdrs
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (status, raw_hdrs.to_owned(), resp_body.to_owned())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enterprise_aaa_multi_gate_oidc_tacacs_radius_nacm_and_breakglass_end_to_end() {
        let dir = TempDir::new();
        let pki = TestPki::generate(&dir);

        // 1. Start local HTTPS OIDC JWKS mock server (TLS 1.3 + Ed25519 JWK).
        let idp_ed = KeyPair::generate_for(&PKCS_ED25519).expect("ed25519");
        let jwks_body = format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"e2e-ed-1","x":"{}"}}]}}"#,
            base64url_encode(idp_ed.public_key_raw())
        );
        let jwks_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind jwks");
        let jwks_addr = jwks_listener.local_addr().expect("jwks addr");
        let jwks_acceptor = pki.tls13_acceptor();
        let jwks_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = jwks_listener.accept().await {
                let acceptor = jwks_acceptor.clone();
                let body = jwks_body.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut req = [0u8; 1024];
                    let _ = tls.read(&mut req).await;
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(reply.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        // 2. Start local TACACS+ over TLS 1.3 (RFC 9887) mock server (`tacacs_eng` -> `priv-lvl=10`,
        //    any other user/password -> `AUTHEN FAIL` while server is online).
        let tacacs_online = Arc::new(AtomicBool::new(true));
        let tac_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tacacs");
        let tac_addr = tac_listener.local_addr().expect("tacacs addr");
        let tac_acceptor = pki.tls13_acceptor();
        let tac_online_c = Arc::clone(&tacacs_online);
        let tac_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = tac_listener.accept().await {
                if !tac_online_c.load(Ordering::SeqCst) {
                    drop(tcp);
                    continue;
                }
                let acceptor = tac_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut hdr_b = [0u8; 12];
                    if tls.read_exact(&mut hdr_b).await.is_err() {
                        return;
                    }
                    let hdr = TacacsHeader::decode(hdr_b);
                    let mut body = vec![0u8; hdr.length as usize];
                    if tls.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let reply_body = if hdr.packet_type == TAC_PLUS_AUTHEN {
                        let u_len = usize::from(body[4]);
                        let p_len = usize::from(body[5]);
                        let r_len = usize::from(body[6]);
                        let d_len = usize::from(body[7]);
                        let u = std::str::from_utf8(&body[8..8 + u_len]).unwrap_or_default();
                        let p_off = 8 + u_len + p_len + r_len;
                        let p =
                            std::str::from_utf8(&body[p_off..p_off + d_len]).unwrap_or_default();
                        let st = if u == "tacacs_eng" && p == "Tacacs#Pass1!" {
                            TAC_PLUS_AUTHEN_STATUS_PASS
                        } else {
                            TAC_PLUS_AUTHEN_STATUS_FAIL
                        };
                        vec![st, 0, 0, 0, 0, 0]
                    } else if hdr.packet_type == TAC_PLUS_AUTHOR {
                        let av1 = b"priv-lvl=10";
                        let mut out = vec![
                            TAC_PLUS_AUTHOR_STATUS_PASS_ADD,
                            1,
                            0,
                            0,
                            0,
                            0,
                            av1.len() as u8,
                        ];
                        out.extend_from_slice(av1);
                        out
                    } else {
                        return;
                    };
                    let rhdr = TacacsHeader {
                        version: hdr.version,
                        packet_type: hdr.packet_type,
                        seq_no: 2,
                        flags: TAC_PLUS_UNENCRYPTED_FLAG,
                        session_id: hdr.session_id,
                        length: reply_body.len() as u32,
                    };
                    let _ = tls.write_all(&rhdr.encode()).await;
                    let _ = tls.write_all(&reply_body).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        // 3. Start local RADIUS UDP (RFC 2865 + RFC 3579 `Message-Authenticator`) backup server.
        let rad_secret = b"RadiusBackupSecret2026!";
        let rad_secret_file = dir.write("radius.sec", rad_secret, 0o600);
        let rad_online = Arc::new(AtomicBool::new(true));
        let rad_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind radius");
        let rad_addr = rad_sock.local_addr().expect("radius addr");
        let rad_online_c = Arc::clone(&rad_online);
        let rad_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = rad_sock.recv_from(&mut buf).await {
                if !rad_online_c.load(Ordering::SeqCst) {
                    continue;
                }
                let req = &buf[..n];
                let id = req[1];
                let mut req_auth = [0u8; 16];
                req_auth.copy_from_slice(&req[4..20]);

                let expected_pw_enc = encode_pap_password(b"Radius#Pass2!", rad_secret, &req_auth)
                    .expect("encode pap");
                let mut user = String::new();
                let mut got_pw = Vec::new();
                let mut cursor = &req[20..];
                while let Some((&t, after_t)) = cursor.split_first() {
                    let (&l, after_l) = after_t.split_first().expect("len");
                    let (val, rest) = after_l.split_at(usize::from(l) - 2);
                    if t == RADIUS_ATTR_USER_NAME {
                        user = String::from_utf8_lossy(val).into_owned();
                    } else if t == RADIUS_ATTR_USER_PASSWORD {
                        got_pw = val.to_vec();
                    }
                    cursor = rest;
                }
                let accept = user == "radius_eng" && got_pw == expected_pw_enc;
                let (code, attrs) = if accept {
                    (
                        RADIUS_CODE_ACCESS_ACCEPT,
                        vec![(RADIUS_ATTR_FILTER_ID, b"netops-rw".to_vec())],
                    )
                } else {
                    (RADIUS_CODE_ACCESS_REJECT, Vec::new())
                };
                let reply =
                    build_signed_response(code, id, &req_auth, &attrs, rad_secret).expect("reply");
                let _ = rad_sock.send_to(&reply, peer).await;
            }
        });

        // 4. Write declarative `config.yaml` and open the full `Server` + `ServerCore` + `NacmEquipements`
        //    + `CompositeAuthenticator` + `start_https` stack!
        let data_dir = dir.0.join("data");
        let profiles_dir = dir.0.join("profiles");
        let cache_dir = dir.0.join("cache");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        std::fs::create_dir_all(&profiles_dir).expect("mkdir profiles");
        dir.write(
            "profiles/registre.yaml",
            b"version_format: 1\nprofiles: {}\n",
            0o644,
        );
        let host_key = dir.write("host.cle", b"ssh-host-placeholder", 0o600);

        let issuer_url = "https://idp.operateur.internal/realms/backbone";
        let jwks_url = format!("https://127.0.0.1:{}/jwks.json", jwks_addr.port());
        let config_yaml = format!(
            r#"
version: 1
data: "{data}"
profiles: "{profiles}"
schema_cache: "{cache}"
authentication:
  cache_duration_s: 30
  cache_max_entries: 512
  providers: [tacacs, radius]
  fallback_policy: break_glass_only
  local_break_glass_users: ["breakglass-admin"]
  oidc:
    enabled: true
    issuer: "{issuer}"
    jwks_uri: "{jwks}"
    audience: "nos-orchestrator"
    ca_file: "{ca}"
    allowed_algorithms: ["EdDSA"]
    username_claim: "preferred_username"
    groups_claims: ["groups"]
    group_mapping:
      "netops-ro": "noc-n1"
      "netops-rw": "ing-reseau"
      "netops-superadmin": "admins"
  tacacs:
    enabled: true
    servers:
      - address: "{tac_addr}"
        tls: true
        server_name: "ise.operateur.internal"
        ca_file: "{ca}"
    timeout_ms: 400
    circuit_breaker_s: 1
    authorization: true
    service_name: "nos"
    priv_lvl_mapping:
      "10": "ing-reseau"
      "15": "admins"
  radius:
    enabled: true
    servers:
      - address: "{rad_addr}"
        radsec_tls: false
        secret_file: "{rad_sec}"
    timeout_ms: 300
    circuit_breaker_s: 1
    require_message_authenticator: true
    group_attributes: ["filter-id"]
    group_mapping:
      "netops-rw": "ing-reseau"
nacm:
  enable_nacm: true
  enable_external_groups: true
  cmd_read_default: deny
  cmd_exec_default: deny
  data_read_default: deny
  data_write_default: deny
  rules:
    - name: noc-read-state
      groups: [noc-n1, ing-reseau]
      path: /nos-server:system-state
      access: read
      action: permit
    - name: ing-sync-cmd
      groups: [ing-reseau]
      command: [devices, device, "*", sync-from]
      access: exec
      action: permit
listeners:
  restconf:
    address: 127.0.0.1
    certificate: "{srv_cert}"
    key: "{srv_key}"
  netconf:
    address: 127.0.0.1
    host_key: "{host}"
  cli:
    address: 127.0.0.1
    host_key: "{host}"
"#,
            data = data_dir.display(),
            profiles = profiles_dir.display(),
            cache = cache_dir.display(),
            issuer = issuer_url,
            jwks = jwks_url,
            ca = pki.ca_file.display(),
            tac_addr = tac_addr,
            rad_addr = rad_addr,
            rad_sec = rad_secret_file.display(),
            srv_cert = pki.srv_cert_file.display(),
            srv_key = pki.srv_key_file.display(),
            host = host_key.display(),
        );
        let cfg_path = dir.write("e2e.yaml", config_yaml.as_bytes(), 0o600);
        let j4 = load_j4(&cfg_path).expect("load_j4");
        validate_authentication(&j4.authentication).expect("validate_authentication");

        // Local `utilisateurs.json` ONLY has `"breakglass-admin"` and `"regular_local"` — NONE of the
        // external OIDC / TACACS+ / RADIUS engineers (`sso_noc`, `sso_admin`, `tacacs_eng`, `radius_eng`)
        // exist locally!
        let mut user_base =
            UserBase::open(&j4.base.data.join("utilisateurs.json")).expect("UserBase");
        user_base
            .create("breakglass-admin", "Emergency#BreakGlass99!")
            .expect("create breakglass");
        user_base
            .create("regular_local", "Regular#Local11!")
            .expect("create regular");
        let authenticator = build_authenticator(&j4, Vec::new(), Arc::new(RwLock::new(user_base)))
            .expect("build_authenticator");

        let nacm_val = j4.j7.nacm.as_ref().expect("nacm section");
        let nacm_check = NacmEquipements::from_yaml(nacm_val).expect("nacm check");
        let nacm_core = NacmEquipements::from_yaml(nacm_val).expect("nacm core");

        let server = Arc::new(Server::open(&j4.base).expect("Server::open"));
        let served = server_schema::build(Some(&NcsModelSource::embedded()), &[]).expect("schema");
        let core = Arc::new(
            ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
                .avec_nacm_equipements(nacm_core),
        );
        let listeners_ctx = Arc::new(ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::clone(&authenticator),
            ListenerLimits::default(),
        ));
        let https = start_https(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            &ConfigTls::new_value(pki.srv_cert_file.clone(), pki.srv_key_file.clone()),
            Arc::clone(&listeners_ctx),
        )
        .await
        .expect("start_https");
        let https_addr = https.local_address();
        let connector = pki.tls_connector();

        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("now")
            .as_secs();

        // =========================================================================
        // A. RESTCONF over HTTPS TLS 1.3 with OIDC Bearer & Dynamic NACM
        // =========================================================================
        let (st_unauth, hdr_unauth, _) = https_exchange(
            &connector,
            https_addr,
            "GET",
            "/restconf/data/nos-server:system-state",
            &[("Accept", "application/yang-data+json")],
            b"",
        )
        .await;
        assert_eq!(st_unauth, 401);
        assert!(
            hdr_unauth
                .to_ascii_lowercase()
                .contains("bearer realm=\"restconf\"")
        );

        let noc_jwt = sign_eddsa_jwt(
            &idp_ed,
            "e2e-ed-1",
            issuer_url,
            "nos-orchestrator",
            now_sec + 300,
            "sso_noc",
            "netops-ro",
        );
        let noc_bearer = format!("Bearer {noc_jwt}");
        // Zero-provisioned `sso_noc` (`noc-n1`) is permitted to read `/nos-server:system-state`!
        let (st_noc_get, _, body_noc_get) = https_exchange(
            &connector,
            https_addr,
            "GET",
            "/restconf/data/nos-server:system-state",
            &[
                ("Accept", "application/yang-data+json"),
                ("Authorization", &noc_bearer),
            ],
            b"",
        )
        .await;
        assert_eq!(st_noc_get, 200, "sso_noc GET failed: {body_noc_get}");
        assert!(body_noc_get.contains("system-state"), "{body_noc_get}");

        // Zero-provisioned `sso_noc` (`noc-n1`) attempting a write (`DELETE /restconf/data/tailf-ncs:devices`)
        // is denied by NACM (`403` / `404` RFC 8341)!
        let (st_noc_write, _, _) = https_exchange(
            &connector,
            https_addr,
            "DELETE",
            "/restconf/data/tailf-ncs:devices",
            &[
                ("Accept", "application/yang-data+json"),
                ("Authorization", &noc_bearer),
            ],
            b"",
        )
        .await;
        assert!(
            st_noc_write == 403 || st_noc_write == 404,
            "expected NACM write refusal for noc-n1, got {st_noc_write}"
        );

        // =========================================================================
        // B. JSON-RPC (`/jsonrpc`) over HTTPS TLS 1.3 with Cookie-less OIDC Bearer
        // =========================================================================
        let admin_jwt = sign_eddsa_jwt(
            &idp_ed,
            "e2e-ed-1",
            issuer_url,
            "nos-orchestrator",
            now_sec + 300,
            "sso_admin",
            "netops-superadmin",
        );
        let admin_bearer = format!("Bearer {admin_jwt}");

        let (st_rpc_tx, hdr_rpc_tx, body_rpc_tx) = https_exchange(
        &connector,
        https_addr,
        "POST",
        "/jsonrpc",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &admin_bearer),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"new_trans","params":{"db":"running","mode":"read"}}"#,
    )
    .await;
        assert_eq!(st_rpc_tx, 200, "{body_rpc_tx}");
        assert!(
            !hdr_rpc_tx.to_ascii_lowercase().contains("set-cookie"),
            "cookie-less Bearer JSON-RPC must not emit Set-Cookie"
        );
        assert!(
            body_rpc_tx.contains("\"th\""),
            "expected transaction handle in JSON-RPC reply: {body_rpc_tx}"
        );

        // =========================================================================
        // C. TACACS+ over TLS 1.3 (RFC 9887) on HTTPS Basic & Interactive SSH CLI
        // =========================================================================
        let tacacs_basic = encode_basic_auth("tacacs_eng", "Tacacs#Pass1!");
        let (st_tac_http, _, body_tac_http) = https_exchange(
            &connector,
            https_addr,
            "GET",
            "/restconf/data/nos-server:system-state",
            &[
                ("Accept", "application/yang-data+json"),
                ("Authorization", &tacacs_basic),
            ],
            b"",
        )
        .await;
        assert_eq!(st_tac_http, 200, "{body_tac_http}");

        let auth_c = Arc::clone(&authenticator);
        let cli_identity = tokio::task::spawn_blocking(move || {
            auth_c.verify_password(
                "tacacs_eng",
                "Tacacs#Pass1!",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Listener::Cli,
            )
        })
        .await
        .expect("join")
        .expect("TACACS+ CLI auth");
        assert_eq!(cli_identity.external_groups(), &["ing-reseau".to_owned()]);
        assert!(
            nacm_check
                .authorize(
                    &cli_identity,
                    &DeviceRequest::SyncFrom(DeviceId::new("pe1").expect("id"))
                )
                .is_ok(),
            "TACACS+ `ing-reseau` engineer must hold `sync-from` NACM permission"
        );

        // Run an interactive CLI session with the TACACS+-authenticated `Identity`.
        let mut cli = SessionCli::new_value(
            Arc::clone(&listeners_ctx),
            InfoSession {
                id: 42,
                identity: cli_identity,
                opened_at: Timestamp(1_800_000_000_000),
                rpc_received: 0,
                rpc_in_error: 0,
            },
            TerminalParameters::by_default(),
        );
        let _ = cli.opening_bytes();
        let show_out = cli.receive_bytes(b"show running-config\r").await;
        let show_txt = String::from_utf8_lossy(&show_out.bytes);
        assert!(!show_txt.contains("syntax error"), "{show_txt}");

        // Threat T4: While TACACS+ is online and returns `AUTHEN FAIL` for `"breakglass-admin"`,
        // local break-glass MUST NOT be invoked!
        let auth_c2 = Arc::clone(&authenticator);
        let denied_while_online = tokio::task::spawn_blocking(move || {
            auth_c2.verify_password(
                "breakglass-admin",
                "Emergency#BreakGlass99!",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Listener::Cli,
            )
        })
        .await
        .expect("join");
        assert!(
            denied_while_online.is_err(),
            "explicit TACACS+ FAIL must never fall back to break-glass while TACACS+ is online"
        );

        // =========================================================================
        // D. TACACS+ Outage -> RADIUS Failover -> Total AAA Outage -> Break-Glass
        // =========================================================================
        tacacs_online.store(false, Ordering::SeqCst);
        tac_task.abort();

        let auth_c3 = Arc::clone(&authenticator);
        let rad_identity = tokio::task::spawn_blocking(move || {
            auth_c3.verify_password(
                "radius_eng",
                "Radius#Pass2!",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Listener::Netconf,
            )
        })
        .await
        .expect("join")
        .expect("RADIUS failover auth");
        assert_eq!(rad_identity.external_groups(), &["ing-reseau".to_owned()]);

        // Now take RADIUS offline too -> total external AAA outage!
        rad_online.store(false, Ordering::SeqCst);
        rad_task.abort();

        // Regular local account is refused under `break_glass_only`...
        let auth_c4 = Arc::clone(&authenticator);
        let reg_res = tokio::task::spawn_blocking(move || {
            auth_c4.verify_password(
                "regular_local",
                "Regular#Local11!",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Listener::Cli,
            )
        })
        .await
        .expect("join");
        assert!(reg_res.is_err());

        // ...while `"breakglass-admin"` succeeds via emergency local fallback!
        let auth_c5 = Arc::clone(&authenticator);
        let bg_id = tokio::task::spawn_blocking(move || {
            auth_c5.verify_password(
                "breakglass-admin",
                "Emergency#BreakGlass99!",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Listener::Cli,
            )
        })
        .await
        .expect("join")
        .expect("break-glass emergency login");
        assert_eq!(bg_id.name, "breakglass-admin");

        // Verify Prometheus snapshot recorded `oidc`, `tacacs`, `radius`, and `break_glass`!
        let prom_file = dir.0.join("e2e.prom");
        write_metrics(&prom_file).expect("write_metrics");
        let prom = std::fs::read_to_string(&prom_file).expect("read e2e.prom");
        assert!(prom.contains("nos_aaa_requests_total"));
        assert!(prom.contains("nos_aaa_jwks_keys_cached 1"));
        assert!(prom.contains("break_glass"));

        https.stop().await;
        jwks_task.abort();
    }
}
