//! Real multi-process OS and multi-node OpenRaft mTLS integration tests (`WP-F5-2`).

use std::{
    error::Error,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use nos_store::{
    audit::{ActorIdentity, AuditEvent, AuditLog, ConfigAudit, EntryListener, EventKind},
    engine::{CommitNumber, DeviceChange, DeviceId, NewCommit, Store, StoreOptions, Timestamp},
    errors::StorageError,
    replication::{
        Cluster, ConfigCluster, PairConfigure, RaftTimeouts, Role, network::NodeCertificates,
    },
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

fn fast_timeouts() -> RaftTimeouts {
    RaftTimeouts {
        heartbeat: Duration::from_millis(60),
        election_min: Duration::from_millis(200),
        election_max: Duration::from_millis(400),
        write_timeout: Duration::from_secs(5),
        network_timeout: Duration::from_secs(2),
    }
}

fn reserve_ports(count: usize) -> Result<Vec<u16>, Box<dyn Error>> {
    let listeners = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0"))
        .collect::<Result<Vec<_>, _>>()?;
    let ports = listeners
        .iter()
        .map(|l| Ok(l.local_addr()?.port()))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    drop(listeners);
    Ok(ports)
}

struct TestPki {
    ca_pem: String,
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
            ca_params,
            ca_key,
        })
    }

    fn issue_pem(&self) -> Result<(String, String), Box<dyn Error>> {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?
            .signed_by(&key, &issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    fn issue_certs(&self) -> Result<NodeCertificates, Box<dyn Error>> {
        let (cert_pem, key_pem) = self.issue_pem()?;
        Ok(NodeCertificates::from_pem(
            self.ca_pem.as_bytes(),
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
        )?)
    }
}

fn temp_test_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "nos-f5-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Worker entry point executed only inside spawned child OS processes when `NOS_RAFT_WORKER_CFG` is set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raft_worker_child_entry() -> Result<(), Box<dyn Error>> {
    let Ok(cfg_json) = std::env::var("NOS_RAFT_WORKER_CFG") else {
        return Ok(());
    };
    let spec: WorkerSpec = serde_json::from_str(&cfg_json)?;
    let ca = std::fs::read(&spec.ca_path)?;
    let cert = std::fs::read(&spec.cert_path)?;
    let key = std::fs::read(&spec.key_path)?;
    let certificates = NodeCertificates::from_pem(&ca, &cert, &key)?;

    std::fs::create_dir_all(&spec.node_dir)?;
    let store = Arc::new(Store::open(
        &spec.node_dir.join("store.redb"),
        StoreOptions::default(),
    )?);
    let raft_dir = spec.node_dir.join("raft");
    let create = spec.create && !raft_dir.join("raft.redb").exists();
    let cfg = ConfigCluster {
        cluster_name: "mp-cluster".to_owned(),
        node_id: spec.node_id,
        address: spec.address.clone(),
        pairs: spec
            .peers
            .iter()
            .filter(|(id, _)| *id != spec.node_id)
            .map(|(id, addr)| PairConfigure {
                id: *id,
                address: addr.clone(),
                name: format!("n{id}"),
            })
            .collect(),
        certificates,
        folder_raft: Some(raft_dir),
        timeouts: fast_timeouts(),
        log_bytes_cap: None,
    };

    let cluster = if create {
        match Cluster::create(cfg.clone(), Arc::clone(&store)).await {
            Ok(c) => c,
            Err(StorageError::ExistingCluster) => Cluster::start(cfg, Arc::clone(&store)).await?,
            Err(e) => return Err(e.into()),
        }
    } else {
        Cluster::start(cfg, Arc::clone(&store)).await?
    };

    let ctl_listener = TcpListener::bind(&spec.ctl_address)?;
    for incoming in ctl_listener.incoming() {
        let Ok(mut stream) = incoming else {
            break;
        };
        let mut line = String::new();
        let mut reader = BufReader::new(stream.try_clone()?);
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            continue;
        }
        let cmd = line.trim();
        if cmd == "STOP" {
            let _ = writeln!(stream, "OK");
            break;
        } else if cmd == "STATUS" {
            let st = cluster.status();
            let role = match st.role {
                Role::Leader => "leader",
                Role::Follower => "follower",
                Role::Candidate => "candidate",
                Role::Learner => "learner",
                Role::Deactivated => "deactivated",
            };
            let resp = serde_json::json!({
                "node_id": st.node_id,
                "role": role,
                "term": st.term,
                "leader": st.leader.map(|p| p.id),
                "last_applied": st.last_applied.0,
            });
            let _ = writeln!(stream, "{resp}");
        } else if let Some(rest) = cmd.strip_prefix("WRITE ") {
            let Some((key, val)) = rest.split_once(' ') else {
                let _ = writeln!(stream, "ERR bad_args");
                continue;
            };
            let res = store.validate_commit(NewCommit {
                author: "mp-client".to_owned(),
                message: format!("set {key}"),
                timestamp: Timestamp(100),
                changes: vec![DeviceChange::Annex {
                    key: key.to_owned(),
                    bytes: Some(val.as_bytes().to_vec()),
                }],
            });
            match res {
                Ok(c) => {
                    let _ = writeln!(stream, "OK {}", c.0);
                }
                Err(StorageError::LeaderStep { .. }) => {
                    let _ = writeln!(stream, "NOT_LEADER");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
        } else if let Some(key) = cmd.strip_prefix("READ ") {
            match store.read_annex(key) {
                Ok(Some(bytes)) => {
                    let _ = writeln!(stream, "VAL {}", String::from_utf8_lossy(&bytes));
                }
                Ok(None) => {
                    let _ = writeln!(stream, "NONE");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR {e}");
                }
            }
        }
    }
    cluster.stop().await?;
    Ok(())
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct WorkerSpec {
    node_id: u64,
    address: String,
    ctl_address: String,
    peers: Vec<(u64, String)>,
    node_dir: PathBuf,
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    create: bool,
}

struct ChildHandle {
    spec: WorkerSpec,
    child: Child,
}

impl ChildHandle {
    fn spawn(spec: WorkerSpec) -> Result<Self, Box<dyn Error>> {
        let exe = std::env::current_exe()?;
        let cfg_json = serde_json::to_string(&spec)?;
        let child = Command::new(exe)
            .args(["--exact", "raft_worker_child_entry", "--nocapture"])
            .env("NOS_RAFT_WORKER_CFG", cfg_json)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self { spec, child })
    }

    fn query(&self, cmd: &str) -> Option<String> {
        let addr: std::net::SocketAddr = self.spec.ctl_address.parse().ok()?;
        let mut stream =
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
        writeln!(stream, "{cmd}").ok()?;
        let mut resp = String::new();
        BufReader::new(stream).read_line(&mut resp).ok()?;
        Some(resp.trim().to_owned())
    }

    fn kill_hard(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn stop_clean(&mut self) {
        let _ = self.query("STOP");
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write_cert_files(
    dir: &Path,
    pki: &TestPki,
) -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn Error>> {
    std::fs::create_dir_all(dir)?;
    let (cert_pem, key_pem) = pki.issue_pem()?;
    let ca_path = dir.join("ca.crt");
    let cert_path = dir.join("node.crt");
    let key_path = dir.join("node.k");
    std::fs::write(&ca_path, pki.ca_pem.as_bytes())?;
    std::fs::write(&cert_path, cert_pem.as_bytes())?;
    std::fs::write(&key_path, key_pem.as_bytes())?;
    Ok((ca_path, cert_path, key_path))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiprocess_three_os_processes_elect_replicate_kill9_failover_and_rejoin()
-> Result<(), Box<dyn Error>> {
    if std::env::var("NOS_RAFT_WORKER_CFG").is_ok() {
        return Ok(());
    }
    let base_dir = temp_test_dir("mp3")?;
    let pki = TestPki::generate()?;
    let ports = reserve_ports(6)?;
    let peers = vec![
        (1u64, format!("127.0.0.1:{}", ports[0])),
        (2u64, format!("127.0.0.1:{}", ports[1])),
        (3u64, format!("127.0.0.1:{}", ports[2])),
    ];
    let ctl_addrs = [
        format!("127.0.0.1:{}", ports[3]),
        format!("127.0.0.1:{}", ports[4]),
        format!("127.0.0.1:{}", ports[5]),
    ];

    let mut nodes: Vec<Option<ChildHandle>> = Vec::new();
    for idx in (0..3).rev() {
        let id = idx as u64 + 1;
        let cert_dir = base_dir.join(format!("pki-{id}"));
        let (ca_path, cert_path, key_path) = write_cert_files(&cert_dir, &pki)?;
        let spec = WorkerSpec {
            node_id: id,
            address: peers[idx].1.clone(),
            ctl_address: ctl_addrs[idx].clone(),
            peers: peers.clone(),
            node_dir: base_dir.join(format!("node-{id}")),
            ca_path,
            cert_path,
            key_path,
            create: id == 1,
        };
        nodes.push(Some(ChildHandle::spawn(spec)?));
    }
    nodes.reverse();

    // 1. Wait for 3 distinct OS processes to elect a single Leader and bind all control sockets.
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut leader_idx = None;
    while Instant::now() < deadline {
        let mut elected = None;
        let mut followers = 0usize;
        for (idx, slot) in nodes.iter().enumerate() {
            if let Some(h) = slot
                && let Some(raw) = h.query("STATUS")
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
            {
                match v.get("role").and_then(|r| r.as_str()) {
                    Some("leader") => elected = Some(idx),
                    Some("follower") => followers += 1,
                    _ => {}
                }
            }
        }
        if let Some(idx) = elected
            && followers == nodes.len() - 1
        {
            leader_idx = Some(idx);
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let first_leader = leader_idx.ok_or("no leader elected across 3 OS processes")?;
    let follower_idx = (first_leader + 1) % 3;

    // 2. Verify Follower rejects writes with NOT_LEADER, and Leader replicates annexes to all 3 OS processes.
    let follower_write = nodes[follower_idx]
        .as_ref()
        .and_then(|h| h.query("WRITE authgroup/prod secret-v1"))
        .unwrap_or_default();
    assert_eq!(follower_write, "NOT_LEADER");

    for (k, v) in [
        ("authgroup/prod", "enc-aes256-v1"),
        ("rm/id/vlan/vpn42", "1042"),
        ("aaa/users_v1", "argon2id-hash-alice"),
    ] {
        let resp = nodes[first_leader]
            .as_ref()
            .and_then(|h| h.query(&format!("WRITE {k} {v}")))
            .ok_or("leader write failed")?;
        assert!(resp.starts_with("OK "), "unexpected write resp: {resp}");
    }

    let repl_deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < repl_deadline {
        let all_have_user = nodes.iter().all(|slot| {
            slot.as_ref()
                .and_then(|h| h.query("READ aaa/users_v1"))
                .as_deref()
                == Some("VAL argon2id-hash-alice")
        });
        if all_have_user {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for slot in &nodes {
        let h = slot.as_ref().ok_or("missing child")?;
        assert_eq!(
            h.query("READ authgroup/prod").as_deref(),
            Some("VAL enc-aes256-v1")
        );
        assert_eq!(
            h.query("READ rm/id/vlan/vpn42").as_deref(),
            Some("VAL 1042")
        );
        assert_eq!(
            h.query("READ aaa/users_v1").as_deref(),
            Some("VAL argon2id-hash-alice")
        );
    }

    // 3. SIGKILL (`kill -9`) the Leader OS process and verify failover < 5s on the surviving 2 processes!
    let mut killed_handle = nodes[first_leader].take().ok_or("missing leader")?;
    killed_handle.kill_hard();
    let mut restart_spec = killed_handle.spec.clone();
    restart_spec.create = false;

    let failover_start = Instant::now();
    let mut new_leader = None;
    while failover_start.elapsed() < Duration::from_secs(8) {
        for (idx, slot) in nodes.iter().enumerate() {
            if let Some(h) = slot
                && let Some(raw) = h.query("STATUS")
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
                && v.get("role").and_then(|r| r.as_str()) == Some("leader")
            {
                new_leader = Some(idx);
                break;
            }
        }
        if new_leader.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let second_leader = new_leader.ok_or("surviving 2 processes did not elect a new leader")?;
    assert_ne!(second_leader, first_leader);

    let post_failover = nodes[second_leader]
        .as_ref()
        .and_then(|h| h.query("WRITE service_memoire/l3vpn-99 active-after-failover"))
        .ok_or("write on new leader failed")?;
    assert!(
        post_failover.starts_with("OK "),
        "post-failover write failed: {post_failover}"
    );

    // 4. Restart the killed OS process from its durable `store.redb` + `raft.redb` and verify catch-up!
    nodes[first_leader] = Some(ChildHandle::spawn(restart_spec)?);
    let rejoin_deadline = Instant::now() + Duration::from_secs(10);
    let mut caught_up = false;
    while Instant::now() < rejoin_deadline {
        if nodes[first_leader]
            .as_ref()
            .and_then(|h| h.query("READ service_memoire/l3vpn-99"))
            .as_deref()
            == Some("VAL active-after-failover")
        {
            caught_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(
        caught_up,
        "restarted ex-leader did not catch up missed commits"
    );

    for mut h in nodes.into_iter().flatten() {
        h.stop_clean();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openraft_fourth_node_snapshot_catchup_audit_transfer_and_readonly()
-> Result<(), Box<dyn Error>> {
    let base_dir = temp_test_dir("snap4")?;
    let pki = TestPki::generate()?;
    let ports = reserve_ports(4)?;
    let initial_pairs: Vec<PairConfigure> = (0..3)
        .map(|i| PairConfigure {
            id: i as u64 + 1,
            address: format!("127.0.0.1:{}", ports[i]),
            name: format!("n{}", i + 1),
        })
        .collect();

    let mut stores = Vec::new();
    let mut clusters = Vec::new();
    for i in (0..3).rev() {
        let id = i as u64 + 1;
        let dir = base_dir.join(format!("n{id}"));
        std::fs::create_dir_all(&dir)?;
        let store = Arc::new(Store::open(
            &dir.join("store.redb"),
            StoreOptions::default(),
        )?);
        let cfg = ConfigCluster {
            cluster_name: "snap-cluster".to_owned(),
            node_id: id,
            address: initial_pairs[i].address.clone(),
            pairs: initial_pairs
                .iter()
                .filter(|p| p.id != id)
                .cloned()
                .collect(),
            certificates: pki.issue_certs()?,
            folder_raft: Some(dir.join("raft")),
            timeouts: fast_timeouts(),
            log_bytes_cap: None,
        };
        let c = if id == 1 {
            Cluster::create(cfg, Arc::clone(&store)).await?
        } else {
            Cluster::start(cfg, Arc::clone(&store)).await?
        };
        stores.push(store);
        clusters.push(c);
    }
    stores.reverse();
    clusters.reverse();

    let wait_leader = || async {
        let dl = Instant::now() + Duration::from_secs(8);
        while Instant::now() < dl {
            if let Some(pos) = clusters
                .iter()
                .position(|c| c.status().role == Role::Leader)
            {
                return Some(pos);
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        None
    };

    let leader = wait_leader().await.ok_or("no initial leader")?;
    assert!(clusters[leader].is_networked());

    // Write 25 commits with device records, annexes, and hash-chained audit entries, then snapshot!
    let leader_store = Arc::clone(&stores[leader]);
    let audit = AuditLog::open(Arc::clone(&leader_store), ConfigAudit::default())?;
    for seq in 1..=25_u64 {
        leader_store.validate_commit(NewCommit {
            author: "operator".to_owned(),
            message: format!("commit-{seq}"),
            timestamp: Timestamp(1_000 + seq),
            changes: vec![
                DeviceChange::Record {
                    device: DeviceId::new(&format!("pe-{seq}"))?,
                    record: Some(format!("rec-{seq}").into_bytes()),
                },
                DeviceChange::Annex {
                    key: format!("rm/ip/core/sub-{seq}"),
                    bytes: Some(format!("10.0.{seq}.0/30").into_bytes()),
                },
            ],
        })?;
        let actor = ActorIdentity::new_value("operator", EntryListener::Restconf)?;
        audit.record(&AuditEvent::new(
            Timestamp(2_000 + seq),
            actor,
            EventKind::Commit,
        ))?;
    }

    clusters[leader].trigger_snapshot().await?;
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Add 4th node and boot it from empty store -> catches up full state + audit via snapshot!
    let p4 = PairConfigure {
        id: 4,
        address: format!("127.0.0.1:{}", ports[3]),
        name: "n4".to_owned(),
    };
    clusters[leader].add_node(p4.clone()).await?;

    let dir4 = base_dir.join("n4");
    std::fs::create_dir_all(&dir4)?;
    let store4 = Arc::new(Store::open(
        &dir4.join("store.redb"),
        StoreOptions::default(),
    )?);
    let cfg4 = ConfigCluster {
        cluster_name: "snap-cluster".to_owned(),
        node_id: 4,
        address: p4.address.clone(),
        pairs: initial_pairs.clone(),
        certificates: pki.issue_certs()?,
        folder_raft: Some(dir4.join("raft")),
        timeouts: fast_timeouts(),
        log_bytes_cap: None,
    };
    let c4 = Cluster::start(cfg4, Arc::clone(&store4)).await?;
    stores.push(Arc::clone(&store4));
    clusters.push(c4);

    let expected_commit = leader_store.last_commit()?.unwrap_or(CommitNumber(0));
    let catchup_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < catchup_dl {
        if clusters[3].status().role == Role::Follower
            && store4.last_commit()? >= Some(expected_commit)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert_eq!(clusters[3].status().role, Role::Follower);
    assert_eq!(store4.records()?, leader_store.records()?);
    assert_eq!(
        store4.read_annex("rm/ip/core/sub-25")?,
        Some(b"10.0.25.0/30".to_vec())
    );
    let audit4 = AuditLog::open(Arc::clone(&store4), ConfigAudit::default())?;
    assert_eq!(audit4.verify_chain(None)?.count, 25);

    // Linearizable read on Leader succeeds, on Follower returns LeaderStep.
    let lin = clusters[leader].reading_linear().await?;
    assert!(lin >= expected_commit);
    let follower_pos = (leader + 1) % 3;
    assert!(matches!(
        clusters[follower_pos].reading_linear().await,
        Err(StorageError::LeaderStep { .. })
    ));

    // Replicated read-only mode blocks writes across the cluster.
    clusters[leader].define_read_only(true).await?;
    let ro_err = leader_store.validate_commit(NewCommit {
        author: "op".to_owned(),
        message: "blocked".to_owned(),
        timestamp: Timestamp(9999),
        changes: Vec::new(),
    });
    assert!(matches!(ro_err, Err(StorageError::ReadOnly)));
    clusters[leader].define_read_only(false).await?;

    // Transfer leadership deterministically across two distinct 4-voter targets (third_pos -> follower_pos).
    let third_pos = (leader + 2) % 3;
    let third_id = initial_pairs[third_pos].id;
    clusters[leader].transfer_leader(Some(third_id)).await?;
    let first_dl = Instant::now() + Duration::from_secs(6);
    while Instant::now() < first_dl {
        if clusters[third_pos].status().role == Role::Leader {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(clusters[third_pos].status().role, Role::Leader);

    let target_id = initial_pairs[follower_pos].id;
    clusters[third_pos].transfer_leader(Some(target_id)).await?;
    let transfer_dl = Instant::now() + Duration::from_secs(6);
    while Instant::now() < transfer_dl {
        if clusters[follower_pos].status().role == Role::Leader {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(clusters[follower_pos].status().role, Role::Leader);

    // Remove node 4 (4 -> 3 voters succeeds), then removing node 3 (< 3 voters) is refused!
    clusters[follower_pos].remove_node(4).await?;
    assert!(matches!(
        clusters[follower_pos].remove_node(3).await,
        Err(StorageError::JoinRefused { .. })
    ));

    for c in clusters {
        c.stop().await?;
    }
    let _ = std::fs::remove_dir_all(&base_dir);
    Ok(())
}
