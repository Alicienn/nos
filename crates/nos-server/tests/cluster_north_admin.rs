//! End-to-end northbound Follower rejection / `307` redirection, `nos-cluster` YANG operational
//! state & RPCs, interactive SSH CLI, J8 `ServerClusterAdmin` (`execute_j8`), live Prometheus
//! metrics watcher, and `ClusterServerAlarms` -> `AlarmTable` integration tests (`WP-F5-4`).

use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};

use nos_compat::ncs_models::NcsModelSource;
use nos_devices::alarms::{AlarmFilter, AlarmType};
use nos_north::{
    cli_interactive::session::SessionCli,
    commands::{ExitCode as CliExitCode, UsersEngine, execute_j8},
    netconf_server::{
        operations::OperationsNetconf,
        session::{RpcProcessing, TerminalParameters},
    },
    restconf::{self, HttpsServer},
    tls::{
        Authenticator, ConfigTls, Core, Identity, Listener, ListenerLimits, ListenersContext,
        Method,
    },
    users::{LocalAuthenticator, UserBase},
};
use nos_server::{
    assembly::{Server, ServerCore},
    cluster::{
        ClusterAlarmSignal, ClusterNode, ConfigNode, LeaderTasks, NODE_ALARM_LOST,
        QUORUM_ALARM_LOST, ResumptionReport, TaskErrorCategory,
    },
    cluster_admin::{
        ClusterServerAlarms, ServerClusterAdmin, is_j8_command, spawn_cluster_metrics_watcher,
    },
    config::Configuration,
    observability,
    server_schema::{self, NOS_CLUSTER_MODULE},
    users_sync::{store_reload_hook, sync_users_at_boot},
};
use nos_store::{
    engine::Timestamp,
    format::SchemasProvider,
    replication::{ConfigCluster, PairConfigure, RaftTimeouts, Role, network::NodeCertificates},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TestPki {
    ca_pem: String,
    ca_der: tokio_rustls::rustls::pki_types::CertificateDer<'static>,
    ca_params: CertificateParams,
    ca_key: KeyPair,
}

impl TestPki {
    fn generate() -> Result<Self, Box<dyn Error>> {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca = ca_params.self_signed(&ca_key)?;
        Ok(Self {
            ca_pem: ca.pem(),
            ca_der: ca.der().clone(),
            ca_params,
            ca_key,
        })
    }

    fn issue_pem_pair(&self) -> Result<(String, String), Box<dyn Error>> {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?
            .signed_by(&key, &issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    fn issue_certs(&self) -> Result<NodeCertificates, Box<dyn Error>> {
        let (cert_pem, key_pem) = self.issue_pem_pair()?;
        Ok(NodeCertificates::from_pem(
            self.ca_pem.as_bytes(),
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
        )?)
    }

    fn https_client_connector(&self) -> Result<tokio_rustls::TlsConnector, Box<dyn Error>> {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(self.ca_der.clone())?;
        let mut client_cfg = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(tokio_rustls::TlsConnector::from(Arc::new(client_cfg)))
    }
}

struct NorthLeaderTasks {
    server: Arc<Server>,
}

impl LeaderTasks for NorthLeaderTasks {
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>
    {
        Box::pin(async move {
            self.server.reload_replicated_state();
            self.server
                .resume_at_startup()
                .await
                .map(|_| ResumptionReport::default())
                .map_err(|_| TaskErrorCategory::Resumption)
        })
    }

    fn start(
        &self,
        _term: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskErrorCategory>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

struct NorthClusterMember {
    id: u64,
    raft_addr: String,
    advertise_url: String,
    https_addr: SocketAddr,
    https_server: HttpsServer,
    server: Arc<Server>,
    core: Arc<ServerCore>,
    context: Arc<ListenersContext>,
    node: Arc<ClusterNode>,
    admin: ServerClusterAdmin,
    alarms: Arc<ClusterServerAlarms>,
    metrics_task: tokio::task::JoinHandle<()>,
}

fn allocate_ports(count: usize) -> Result<Vec<u16>, Box<dyn Error>> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let l = TcpListener::bind("127.0.0.1:0")?;
        ports.push(l.local_addr()?.port());
        listeners.push(l);
    }
    drop(listeners);
    Ok(ports)
}

async fn spawn_north_member(
    root: &Path,
    id: u64,
    all_addrs: &[(u64, String, String)],
    pki: &TestPki,
) -> Result<NorthClusterMember, Box<dyn Error>> {
    let node_dir = root.join(format!("north-node-{id}"));
    let data_dir = node_dir.join("data");
    let cache_dir = node_dir.join("cache");
    let tls_dir = node_dir.join("tls");
    let profiles_dir = root.join("profiles");
    std::fs::create_dir_all(&data_dir)?;
    std::fs::create_dir_all(&cache_dir)?;
    std::fs::create_dir_all(&tls_dir)?;
    std::fs::create_dir_all(&profiles_dir)?;

    let cfg = Configuration {
        data: data_dir.clone(),
        cache_schemas: cache_dir,
        profiles: profiles_dir,
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&cfg)?);

    let users_path = data_dir.join("utilisateurs.json");
    sync_users_at_boot(&server.shared_store(), &users_path)?;
    let user_base = Arc::new(RwLock::new(UserBase::open(&users_path)?));
    let auth = Arc::new(
        LocalAuthenticator::try_new(
            Arc::clone(&user_base),
            Vec::new(),
            Duration::from_secs(60),
            4,
        )?
        .with_external_reload(store_reload_hook(server.shared_store())),
    );
    server.attach_user_authenticator(user_base, Arc::clone(&auth));
    let authenticator: Arc<dyn Authenticator> = auth;

    let (_, my_addr, my_adv) = all_addrs
        .iter()
        .find(|(nid, _, _)| *nid == id)
        .cloned()
        .ok_or("missing local node address")?;
    let pairs: Vec<PairConfigure> = all_addrs
        .iter()
        .filter(|(nid, _, _)| *nid != id)
        .map(|(nid, addr, _)| PairConfigure {
            id: *nid,
            address: addr.clone(),
            name: "nos-north-ha".to_owned(),
        })
        .collect();

    let raft_dir = data_dir.join("raft");
    let config_cluster = ConfigCluster {
        cluster_name: "nos-north-ha".to_owned(),
        node_id: id,
        address: my_addr.clone(),
        pairs,
        certificates: pki.issue_certs()?,
        folder_raft: Some(raft_dir),
        timeouts: RaftTimeouts {
            heartbeat: Duration::from_millis(80),
            election_min: Duration::from_millis(240),
            election_max: Duration::from_millis(480),
            write_timeout: Duration::from_secs(5),
            ..RaftTimeouts::default()
        },
        log_bytes_cap: None,
    };

    let alarms = Arc::new(ClusterServerAlarms::new(Arc::clone(server.alarm_table())));
    let schemas_provider: Arc<dyn SchemasProvider + Send + Sync> = server.clone();
    let srv_for_apply = Arc::clone(&server);
    let node = Arc::new(
        ClusterNode::start_with_schemas(
            ConfigNode {
                cluster: config_cluster,
                max_protocol: 2,
                create: id == 1,
            },
            server.shared_store(),
            Some(schemas_provider),
            Some(Arc::new(move |_| {
                srv_for_apply.reload_replicated_state();
            })),
            Arc::new(NorthLeaderTasks {
                server: Arc::clone(&server),
            }),
            alarms.clone(),
        )
        .await?,
    );
    server.attach_cluster_node(Arc::clone(&node));

    let ncs = NcsModelSource::embedded();
    let served = server_schema::build(Some(&ncs), &[])?;
    let mut sources_yang = HashMap::new();
    sources_yang.insert(
        ("nos-cluster".to_owned(), None),
        NOS_CLUSTER_MODULE.to_owned(),
    );
    for (name, text) in nos_compat::ncs_models::EMBEDDED_YANG_MODELS {
        sources_yang.insert((name.to_owned(), None), text.to_owned());
    }
    let core = Arc::new(
        ServerCore::with_sources(Arc::clone(&server), Arc::new(served.schema), sources_yang)
            .with_package_modules(served.package_modules)
            .with_cli_host_name(Some(format!("nos-{id}"))),
    );
    core.attach_cluster_arc(Arc::clone(&node));

    let core_trait: Arc<dyn Core> = core.clone();
    let context = Arc::new(ListenersContext::new(
        core_trait,
        authenticator,
        ListenerLimits::default(),
    ));

    let (https_cert_pem, https_key_pem) = pki.issue_pem_pair()?;
    let cert_path = tls_dir.join("restconf.crt");
    let key_path = tls_dir.join("restconf.key");
    std::fs::write(&cert_path, https_cert_pem)?;
    std::fs::write(&key_path, https_key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let tls_cfg = ConfigTls::new_value(cert_path, key_path);
    let https_server = restconf::start_https(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &tls_cfg,
        Arc::clone(&context),
    )
    .await?;
    let https_addr = https_server.local_address();

    let admin = ServerClusterAdmin::new(
        server.shared_store(),
        Some(Arc::clone(&node)),
        "nos-north-ha".to_owned(),
        Default::default(),
    );
    let metrics_task = spawn_cluster_metrics_watcher(Arc::clone(&node));

    Ok(NorthClusterMember {
        id,
        raft_addr: my_addr,
        advertise_url: my_adv,
        https_addr,
        https_server,
        server,
        core,
        context,
        node,
        admin,
        alarms,
        metrics_task,
    })
}

async fn wait_for_cluster_ready(members: &[NorthClusterMember]) -> Result<usize, Box<dyn Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        if let Some((idx, leader)) = members
            .iter()
            .enumerate()
            .find(|(_, m)| m.node.status().role == Role::Leader && m.node.is_ready_for_writes())
        {
            let all_know_leader = members.iter().all(|m| {
                m.node
                    .status()
                    .leader
                    .as_ref()
                    .is_some_and(|l| l.id == leader.id)
            });
            if all_know_leader {
                return Ok(idx);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for 3-node northbound cluster readiness".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn basic_auth_header(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        encode_base64(format!("{user}:{pass}").as_bytes())
    )
}

struct HttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

struct HttpsRequest<'a> {
    method: &'a str,
    uri: &'a str,
    auth: Option<&'a str>,
    content_type: Option<&'a str>,
    accept: Option<&'a str>,
    cookie: Option<&'a str>,
    body: &'a str,
}

async fn send_https(
    connector: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    request: HttpsRequest<'_>,
) -> Result<HttpResponse, Box<dyn Error>> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost")?;
    let mut tls = connector.connect(server_name, tcp).await?;

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        request.method,
        request.uri,
        request.body.len()
    );
    if let Some(a) = request.auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    if let Some(ct) = request.content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(ac) = request.accept {
        req.push_str(&format!("Accept: {ac}\r\n"));
    }
    if let Some(ck) = request.cookie {
        req.push_str(&format!("Cookie: {ck}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(request.body);

    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await?;
    let text = String::from_utf8(raw)?;
    let (head, raw_body) = text
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP/1.1 response")?;
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("missing status line")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing HTTP status code")?
        .parse::<u16>()?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let decoded_body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_owned()
    };
    Ok(HttpResponse {
        status,
        headers,
        body: decoded_body,
    })
}

fn decode_chunked_body(mut input: &str) -> String {
    let mut out = String::new();
    while let Some((len_hex, rest)) = input.split_once("\r\n") {
        let len_clean = len_hex.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(len_clean, 16) else {
            break;
        };
        if n == 0 || rest.len() < n {
            break;
        }
        out.push_str(&rest[..n]);
        input = rest[n..].strip_prefix("\r\n").unwrap_or(&rest[n..]);
    }
    out
}

async fn cli_exec(session: &mut SessionCli, line: &str) -> String {
    let payload = format!("{line}\r\n");
    let out = session.receive_bytes(payload.as_bytes()).await;
    String::from_utf8_lossy(&out.bytes).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn northbound_follower_gates_yang_cli_j8_metrics_and_alarms_end_to_end()
-> Result<(), Box<dyn Error>> {
    let root: PathBuf = std::env::temp_dir().join(format!(
        "nos-f5-north-admin-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&root)?;

    let pki = TestPki::generate()?;
    let https_client = pki.https_client_connector()?;
    let ports = allocate_ports(3)?;
    let all_addrs: Vec<(u64, String, String)> = ports
        .iter()
        .enumerate()
        .map(|(i, port)| {
            let id = (i + 1) as u64;
            (
                id,
                format!("127.0.0.1:{port}"),
                format!("https://nos-{id}.cluster.local:{}", 8880 + id),
            )
        })
        .collect();

    let mut members = Vec::with_capacity(3);
    for id in 1..=3_u64 {
        members.push(spawn_north_member(&root, id, &all_addrs, &pki).await?);
    }
    let leader_idx = wait_for_cluster_ready(&members).await?;
    let follower_idx = (0..3).find(|i| *i != leader_idx).ok_or("no follower")?;
    let admin_pass = "ClusterAdminSecret-2026!";
    members[leader_idx]
        .server
        .add_user("admin", admin_pass)
        .await?;
    let auth_hdr = basic_auth_header("admin", admin_pass);

    // Wait for replicated user to hydrate on Follower.
    let auth_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let localhost: IpAddr = "127.0.0.1".parse()?;
    loop {
        if members[follower_idx]
            .context
            .authenticator
            .verify_password("admin", admin_pass, localhost, Listener::Restconf)
            .is_ok()
        {
            break;
        }
        if tokio::time::Instant::now() >= auth_deadline {
            return Err("timed out waiting for admin user replication on follower".into());
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // -------------------------------------------------------------------------
    // 1. RESTCONF operational read `/restconf/data/nos-cluster:cluster-state`
    // -------------------------------------------------------------------------
    for idx in [leader_idx, follower_idx] {
        let resp = send_https(
            &https_client,
            members[idx].https_addr,
            HttpsRequest {
                method: "GET",
                uri: "/restconf/data/nos-cluster:cluster-state",
                auth: Some(&auth_hdr),
                content_type: None,
                accept: Some("application/yang-data+json"),
                cookie: None,
                body: "",
            },
        )
        .await?;
        assert_eq!(resp.status, 200, "GET cluster-state failed: {}", resp.body);
        let doc: yaml_serde::Value = yaml_serde::from_str(&resp.body)?;
        let st = &doc["nos-cluster:cluster-state"];
        assert_eq!(st["quorum"].as_bool(), Some(true), "body: {}", resp.body);
        assert_eq!(
            st["role"].as_str(),
            Some(if idx == leader_idx {
                "leader"
            } else {
                "follower"
            })
        );
        assert_eq!(
            st["leader-id"].as_str(),
            Some(members[leader_idx].id.to_string().as_str()),
            "leader-id mismatch: {}",
            resp.body
        );
        assert_eq!(st["member"].as_sequence().map(Vec::len), Some(3));
    }

    // -------------------------------------------------------------------------
    // 2. RESTCONF Follower write rejection (`503` + `Retry-After: 1` + `X-Nos-Leader`)
    // -------------------------------------------------------------------------
    let kicker_payload = r#"{"nos-kickers:kickers":{"data-kicker":[{"id":"k1","monitor":"/nos-kickers:kickers","trigger-expr":"true()","kick-node":"/nos-kickers:kickers","action-name":"noop"}]}}"#;
    let r_503 = send_https(
        &https_client,
        members[follower_idx].https_addr,
        HttpsRequest {
            method: "PUT",
            uri: "/restconf/data/nos-kickers:kickers",
            auth: Some(&auth_hdr),
            content_type: Some("application/yang-data+json"),
            accept: Some("application/yang-data+json"),
            cookie: None,
            body: kicker_payload,
        },
    )
    .await?;
    assert_eq!(r_503.status, 503, "body: {}", r_503.body);
    assert_eq!(
        r_503.headers.get("retry-after").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        r_503.headers.get("x-nos-leader").map(String::as_str),
        Some(members[leader_idx].raft_addr.as_str())
    );
    let err_503: yaml_serde::Value = yaml_serde::from_str(&r_503.body)?;
    assert_eq!(
        err_503["ietf-restconf:errors"]["error"][0]["error-app-tag"].as_str(),
        Some("not-leader"),
        "RESTCONF 503 payload: {}",
        r_503.body
    );

    // Also verify Follower RPC rejection (`503`) before enabling `redirect_writes`.
    let ro_rpc_body = r#"{"nos-cluster:input":{"enabled":true}}"#;
    let rpc_503 = send_https(
        &https_client,
        members[follower_idx].https_addr,
        HttpsRequest {
            method: "POST",
            uri: "/restconf/operations/nos-cluster:cluster-set-read-only",
            auth: Some(&auth_hdr),
            content_type: Some("application/yang-data+json"),
            accept: Some("application/yang-data+json"),
            cookie: None,
            body: ro_rpc_body,
        },
    )
    .await?;
    assert_eq!(rpc_503.status, 503);
    assert_eq!(
        rpc_503.headers.get("retry-after").map(String::as_str),
        Some("1")
    );

    // -------------------------------------------------------------------------
    // 3. RESTCONF Follower opt-in `307 Temporary Redirect` (`redirect_writes: true`)
    // -------------------------------------------------------------------------
    let mut peer_restconf = HashMap::new();
    for (nid, raddr, adv) in &all_addrs {
        peer_restconf.insert(nid.to_string(), adv.clone());
        peer_restconf.insert(raddr.clone(), adv.clone());
    }
    members[follower_idx].core.set_cluster_redirect_policy(
        "nos-north-ha".to_owned(),
        true,
        peer_restconf,
    );
    let r_307 = send_https(
        &https_client,
        members[follower_idx].https_addr,
        HttpsRequest {
            method: "PUT",
            uri: "/restconf/data/nos-kickers:kickers?dry-run=native",
            auth: Some(&auth_hdr),
            content_type: Some("application/yang-data+json"),
            accept: Some("application/yang-data+json"),
            cookie: None,
            body: kicker_payload,
        },
    )
    .await?;
    assert_eq!(r_307.status, 307, "body: {}", r_307.body);
    let expected_loc = format!(
        "{}/restconf/data/nos-kickers:kickers?dry-run=native",
        members[leader_idx].advertise_url
    );
    assert_eq!(
        r_307.headers.get("location").map(String::as_str),
        Some(expected_loc.as_str())
    );
    assert!(!r_307.headers.contains_key("x-nos-internal-redirect-base"));

    // -------------------------------------------------------------------------
    // 4. NETCONF Follower write rejection (`step-leader` + `<error-info><leader>`)
    // -------------------------------------------------------------------------
    let nc_ops = OperationsNetconf::new_items(Arc::clone(&members[follower_idx].context));
    assert!(
        nc_ops
            .module_capabilities()
            .iter()
            .any(|c| c.contains("module=nos-cluster")),
        "NETCONF capabilities must announce nos-cluster"
    );
    let nc_session = members[follower_idx].context.sessions.open(
        &Identity {
            name: "admin".to_owned(),
            method: Method::Password,
            listener: Listener::Netconf,
            address: localhost,
            session: None,
        },
        Timestamp(1_700_000_000_000),
    )?;
    let lock_rpc = br#"<rpc message-id="42" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><lock><target><candidate/></target></lock></rpc>"#;
    let nc_reply = nc_ops.process_rpc(lock_rpc, &nc_session.info).await;
    let nc_xml = String::from_utf8(nc_reply.xml)?;
    assert!(
        nc_xml.contains("<error-app-tag>step-leader</error-app-tag>"),
        "NETCONF reply: {nc_xml}"
    );
    assert!(
        nc_xml.contains(&format!(
            "<error-info><leader>{}</leader></error-info>",
            members[leader_idx].raft_addr
        )),
        "NETCONF error-info must expose leader without redirect-base: {nc_xml}"
    );
    assert!(!nc_xml.contains("redirect-base"), "{nc_xml}");

    let edit_rpc = br#"<rpc message-id="43" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><edit-config><target><running/></target><config><kickers xmlns="urn:nos:kickers"><data-kicker><id>k2</id><monitor>/nos-kickers:kickers</monitor><trigger-expr>true()</trigger-expr><kick-node>/nos-kickers:kickers</kick-node><action-name>noop</action-name></data-kicker></kickers></config></edit-config></rpc>"#;
    let nc_edit_reply = nc_ops.process_rpc(edit_rpc, &nc_session.info).await;
    let nc_edit_xml = String::from_utf8(nc_edit_reply.xml)?;
    assert!(
        nc_edit_xml.contains("<error-app-tag>step-leader</error-app-tag>"),
        "NETCONF edit-config reply: {nc_edit_xml}"
    );
    members[follower_idx]
        .context
        .sessions
        .close(nc_session.info.id);

    // -------------------------------------------------------------------------
    // 5. JSON-RPC Follower write rejection (`-32010`, `cluster.not_leader`, `data.leader`)
    // -------------------------------------------------------------------------
    let login_req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"login","params":{{"user":"admin","passwd":"{admin_pass}"}}}}"#
    );
    let jr_login = send_https(
        &https_client,
        members[follower_idx].https_addr,
        HttpsRequest {
            method: "POST",
            uri: "/jsonrpc",
            auth: None,
            content_type: Some("application/json"),
            accept: Some("application/json"),
            cookie: None,
            body: &login_req,
        },
    )
    .await?;
    assert_eq!(jr_login.status, 200);
    let set_cookie = jr_login
        .headers
        .get("set-cookie")
        .ok_or("missing JSON-RPC session cookie")?;
    let session_cookie = set_cookie
        .split(';')
        .next()
        .ok_or("empty cookie")?
        .to_owned();

    let nt_resp = send_https(
        &https_client,
        members[follower_idx].https_addr,
        HttpsRequest {
            method: "POST",
            uri: "/jsonrpc",
            auth: None,
            content_type: Some("application/json"),
            accept: Some("application/json"),
            cookie: Some(&session_cookie),
            body: r#"{"jsonrpc":"2.0","id":2,"method":"new_trans","params":{"db":"running","mode":"read_write"}}"#,
        },
    )
    .await?;
    let nt_json: yaml_serde::Value = yaml_serde::from_str(&nt_resp.body)?;
    let th = nt_json["result"]["th"]
        .as_u64()
        .ok_or("missing transaction handle")?;

    let create_req = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"create","params":{{"th":{th},"path":"/nos-kickers:kickers/data-kicker{{k1}}"}}}}"#
    );
    let _ = send_https(
        &https_client,
        members[follower_idx].https_addr,
        HttpsRequest {
            method: "POST",
            uri: "/jsonrpc",
            auth: None,
            content_type: Some("application/json"),
            accept: Some("application/json"),
            cookie: Some(&session_cookie),
            body: &create_req,
        },
    )
    .await?;
    for (leaf, val) in [
        ("monitor", "/nos-kickers:kickers"),
        ("trigger-expr", "true()"),
        ("kick-node", "/nos-kickers:kickers"),
        ("action-name", "noop"),
    ] {
        let sv_req = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"set_value","params":{{"th":{th},"path":"/nos-kickers:kickers/data-kicker{{k1}}/{leaf}","value":"{val}"}}}}"#
        );
        let _ = send_https(
            &https_client,
            members[follower_idx].https_addr,
            HttpsRequest {
                method: "POST",
                uri: "/jsonrpc",
                auth: None,
                content_type: Some("application/json"),
                accept: Some("application/json"),
                cookie: Some(&session_cookie),
                body: &sv_req,
            },
        )
        .await?;
    }

    let commit_req =
        format!(r#"{{"jsonrpc":"2.0","id":5,"method":"validate_commit","params":{{"th":{th}}}}}"#);
    let jc_resp = send_https(
        &https_client,
        members[follower_idx].https_addr,
        HttpsRequest {
            method: "POST",
            uri: "/jsonrpc",
            auth: None,
            content_type: Some("application/json"),
            accept: Some("application/json"),
            cookie: Some(&session_cookie),
            body: &commit_req,
        },
    )
    .await?;
    assert_eq!(jc_resp.status, 200);
    let jc_json: yaml_serde::Value = yaml_serde::from_str(&jc_resp.body)?;
    assert_eq!(
        jc_json["error"]["code"].as_i64(),
        Some(-32010),
        "JSON-RPC reply: {}",
        jc_resp.body
    );
    assert_eq!(
        jc_json["error"]["type"].as_str(),
        Some("cluster.not_leader"),
        "{}",
        jc_resp.body
    );
    assert_eq!(
        jc_json["error"]["data"]["leader"].as_str(),
        Some(members[leader_idx].raft_addr.as_str()),
        "{}",
        jc_resp.body
    );

    // -------------------------------------------------------------------------
    // 6. RESTCONF YANG RPC on Leader (`cluster-set-read-only`) + replication to Follower
    // -------------------------------------------------------------------------
    let ro_resp = send_https(
        &https_client,
        members[leader_idx].https_addr,
        HttpsRequest {
            method: "POST",
            uri: "/restconf/operations/nos-cluster:cluster-set-read-only",
            auth: Some(&auth_hdr),
            content_type: Some("application/yang-data+json"),
            accept: Some("application/yang-data+json"),
            cookie: None,
            body: ro_rpc_body,
        },
    )
    .await?;
    assert_eq!(ro_resp.status, 200, "body: {}", ro_resp.body);
    let ro_json: yaml_serde::Value = yaml_serde::from_str(&ro_resp.body)?;
    assert!(
        ro_json["nos-cluster:output"]["result"]
            .as_str()
            .is_some_and(|s| s.contains("true")),
        "{}",
        ro_resp.body
    );
    let ro_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !members[follower_idx].node.status().read_only {
        if tokio::time::Instant::now() >= ro_deadline {
            return Err("timed out waiting for read-only=true replication on follower".into());
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // -------------------------------------------------------------------------
    // 7. J8 `ServerClusterAdmin` + `execute_j8` (`cluster status`, `cluster read-only off`, `queue list`)
    // -------------------------------------------------------------------------
    assert!(is_j8_command(&["cluster".to_owned(), "status".to_owned()]));
    assert!(is_j8_command(&["queue".to_owned(), "list".to_owned()]));
    assert!(!is_j8_command(&["devices".to_owned()]));

    let mut out = Vec::new();
    let mut err = Vec::new();
    let st_code = execute_j8(
        &["cluster".to_owned(), "status".to_owned()],
        &members[leader_idx].admin,
        &mut out,
        &mut err,
    );
    assert_eq!(
        st_code,
        CliExitCode::Success,
        "err: {}",
        String::from_utf8_lossy(&err)
    );
    let st_txt = String::from_utf8(out.clone())?;
    assert!(st_txt.contains("leader"), "{st_txt}");

    // Turning read-only off on Follower via J8 CLI returns `ExitCode::LeaderStep` (20)!
    out.clear();
    err.clear();
    let fol_ro_code = execute_j8(
        &[
            "cluster".to_owned(),
            "read-only".to_owned(),
            "no".to_owned(),
        ],
        &members[follower_idx].admin,
        &mut out,
        &mut err,
    );
    assert_eq!(fol_ro_code, CliExitCode::LeaderStep);

    // Turning read-only off on Leader via J8 CLI succeeds (0)!
    out.clear();
    err.clear();
    let ldr_ro_code = execute_j8(
        &[
            "cluster".to_owned(),
            "read-only".to_owned(),
            "no".to_owned(),
        ],
        &members[leader_idx].admin,
        &mut out,
        &mut err,
    );
    assert_eq!(
        ldr_ro_code,
        CliExitCode::Success,
        "err: {}",
        String::from_utf8_lossy(&err)
    );
    assert!(!members[leader_idx].node.status().read_only);

    out.clear();
    err.clear();
    let ql_code = execute_j8(
        &["queue".to_owned(), "list".to_owned()],
        &members[leader_idx].admin,
        &mut out,
        &mut err,
    );
    assert_eq!(ql_code, CliExitCode::Success);

    // -------------------------------------------------------------------------
    // 8. Interactive SSH CLI (`SessionCli`): `show cluster status`, `cluster read-only`, `cluster transfer-leadership`
    // -------------------------------------------------------------------------
    let cli_open = members[leader_idx].context.sessions.open(
        &Identity {
            name: "admin".to_owned(),
            method: Method::Password,
            listener: Listener::Cli,
            address: localhost,
            session: None,
        },
        Timestamp(1_700_000_000_000),
    )?;
    let cli_session_id = cli_open.info.id;
    let mut cli = SessionCli::new_value(
        Arc::clone(&members[leader_idx].context),
        cli_open.info,
        TerminalParameters::by_default(),
    );
    let _ = cli.opening_bytes();

    let show_out = cli_exec(&mut cli, "show cluster status").await;
    assert!(
        show_out.contains("role: leader") && show_out.contains("quorum: true"),
        "CLI show cluster status: {show_out}"
    );

    let ro_on_cli = cli_exec(&mut cli, "cluster read-only true").await;
    assert!(ro_on_cli.contains("read-only set to true"), "{ro_on_cli}");
    assert!(members[leader_idx].node.status().read_only);

    let ro_off_cli = cli_exec(&mut cli, "cluster read-only false").await;
    assert!(
        ro_off_cli.contains("read-only set to false"),
        "{ro_off_cli}"
    );
    assert!(!members[leader_idx].node.status().read_only);

    // Transfer leadership via interactive CLI and wait for Follower to become new Leader!
    let target_follower_id = members[follower_idx].id;
    let transfer_cli = cli_exec(
        &mut cli,
        &format!("cluster transfer-leadership {target_follower_id}"),
    )
    .await;
    assert!(
        transfer_cli.contains("leadership transfer requested"),
        "{transfer_cli}"
    );
    members[leader_idx].context.sessions.close(cli_session_id);

    let step_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if members
            .iter()
            .any(|m| m.id != members[leader_idx].id && m.node.status().role == Role::Leader)
        {
            break;
        }
        if tokio::time::Instant::now() >= step_deadline {
            return Err("timed out waiting for CLI leadership transfer".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // -------------------------------------------------------------------------
    // 9. Live Prometheus HTTP scrape (`serve_metrics` + `spawn_cluster_metrics_watcher`)
    // -------------------------------------------------------------------------
    tokio::time::sleep(Duration::from_millis(300)).await;
    let m_port = allocate_ports(1)?[0];
    let m_addr: SocketAddr = format!("127.0.0.1:{m_port}").parse()?;
    let metrics_srv = observability::serve_metrics(m_addr).await?;
    let mut tcp = tokio::net::TcpStream::connect(m_addr).await?;
    tcp.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw_metrics = Vec::new();
    tcp.read_to_end(&mut raw_metrics).await?;
    let metrics_text = String::from_utf8(raw_metrics)?;
    assert!(metrics_text.contains("200 OK"), "{metrics_text}");
    for metric_name in [
        "nos_cluster_role{",
        "nos_cluster_term ",
        "nos_cluster_quorum 1",
        "nos_cluster_lag_entries{",
        "nos_cluster_replication_lag{",
        "nos_cluster_elections_total ",
    ] {
        assert!(
            metrics_text.contains(metric_name),
            "missing Prometheus metric `{metric_name}` in:\n{metrics_text}"
        );
    }
    assert!(
        metrics_text.contains("nos_cluster_peers_up 2")
            || metrics_text.contains("nos_cluster_peers_up 1"),
        "expected positive nos_cluster_peers_up in:\n{metrics_text}"
    );
    observability::stop_metrics();
    metrics_srv.abort();
    let _ = metrics_srv.await;

    // -------------------------------------------------------------------------
    // 10. `ClusterServerAlarms` -> `AlarmTable` raise, clear, and store persistence
    // -------------------------------------------------------------------------
    let new_leader_idx = wait_for_cluster_ready(&members).await?;
    let new_follower_idx = (0..3)
        .find(|i| *i != new_leader_idx)
        .ok_or("no follower after transfer")?;
    let alarm_table = members[new_leader_idx].server.alarm_table();
    let quorum_filter = |erased: bool| AlarmFilter {
        alarm_type: Some(AlarmType::Other(QUORUM_ALARM_LOST.to_owned())),
        erased: Some(erased),
        ..AlarmFilter::default()
    };
    members[new_leader_idx].alarms.raise(
        QUORUM_ALARM_LOST,
        None,
        "majority temporarily unreachable",
    );
    members[new_leader_idx]
        .alarms
        .raise(NODE_ALARM_LOST, Some(99), "peer node 99 unreachable");

    let active_quorum = alarm_table.list_entries(quorum_filter(false))?;
    assert_eq!(active_quorum.len(), 1, "expected active quorum-lost alarm");
    let active_node99 = alarm_table
        .list_entries(AlarmFilter {
            alarm_type: Some(AlarmType::Other(NODE_ALARM_LOST.to_owned())),
            erased: Some(false),
            ..AlarmFilter::default()
        })?
        .into_iter()
        .filter(|a| a.key.managed_object.as_text() == "node-99")
        .count();
    assert_eq!(active_node99, 1, "expected active node-99 alarm");

    members[new_leader_idx]
        .alarms
        .erase(QUORUM_ALARM_LOST, None);
    let active_after_clear = alarm_table.list_entries(quorum_filter(false))?;
    assert_eq!(active_after_clear.len(), 0);
    let cleared_quorum = alarm_table.list_entries(quorum_filter(true))?;
    assert_eq!(cleared_quorum.len(), 1);
    assert!(members[new_leader_idx].server.persist_alarms_j7()? >= 2);
    assert_eq!(members[new_follower_idx].server.persist_alarms_j7()?, 0);

    // Clean shutdown of all 3 nodes.
    for member in members {
        member.https_server.stop().await;
        member.metrics_task.abort();
        let _ = member.metrics_task.await;
        member.node.stop_shared().await?;
    }
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
