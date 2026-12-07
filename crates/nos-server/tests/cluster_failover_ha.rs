//! End-to-end 3-node `OpenRaft` mTLS High-Availability failover, southbound fencing,
//! replicated cache reload, and user database (`"aaa/users_v1"`) replication tests (`WP-F5-3`).

use std::{
    error::Error,
    future::Future,
    net::{IpAddr, TcpListener},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use nos_data::{path::DataPath, tree::DataTree};
use nos_devices::inventory::{CredentialsSource, Device};
use nos_north::{
    commands::{Engine, TransactionsEngine, UsersEngine},
    tls::{Authenticator, Listener},
    users::{LocalAuthenticator, UserBase},
};
use nos_server::{
    assembly::Server,
    cluster::{
        ClusterAlarmSignal, ClusterNode, ConfigNode, LeaderTasks, ResumptionReport,
        TaskErrorCategory,
    },
    config::Configuration,
    users_sync::{USERS_ANNEX_KEY, store_reload_hook, sync_users_at_boot},
};
use nos_store::{
    engine::DeviceId,
    format::SchemasProvider,
    replication::{ConfigCluster, PairConfigure, RaftTimeouts, Role, network::NodeCertificates},
};
use nos_testkit::{
    sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle},
    sim_store::Datastore,
};
use nos_txn::plan::ModificationTarget;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

const ROUTER_MODULE_NS: &str = "urn:test:ha-router";
const ROUTER_MODULE_YANG: &str = r#"module ha-router {
  yang-version 1.1;
  namespace "urn:test:ha-router";
  prefix har;
  revision 2026-01-01;

  container router {
    leaf hostname {
      type string;
    }
    leaf bgp-asn {
      type uint32;
    }
  }
}
"#;

const ROUTER_PROFILE_YAML: &str = r#"name: ha-router-sim
brand: nos
model: ha-sim
family: nos
software_versions: ["1.0"]
support_level: simulateur
recognition:
  - "urn:test:ha-router*"
transport:
  type: netconf
  port: 830
modules:
  source: get-schema
  departure: ["ha-router"]
  exclude: ["ietf-*"]
target_datastore: candidate
acquire_lock: true
validate_before_commit: true
read_filters:
  - '<router xmlns="urn:test:ha-router"/>'
write_strategy:
  type: candidate-commit
"#;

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

    fn issue_certs(&self) -> Result<NodeCertificates, Box<dyn Error>> {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?
            .signed_by(&key, &issuer)?;
        Ok(NodeCertificates::from_pem(
            self.ca_pem.as_bytes(),
            cert.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
        )?)
    }
}

struct HaLeaderTasks {
    server: Arc<Server>,
}

impl LeaderTasks for HaLeaderTasks {
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>
    {
        Box::pin(async move {
            self.server
                .conclude_leader_intentions()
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

#[derive(Default)]
struct NoopAlarms;

impl ClusterAlarmSignal for NoopAlarms {
    fn raise(&self, _alarm_type: &'static str, _node: Option<u64>, _text: &str) {}
    fn erase(&self, _alarm_type: &'static str, _node: Option<u64>) {}
}

struct HaNode {
    id: u64,
    server: Arc<Server>,
    cluster: Arc<ClusterNode>,
    authenticator: Arc<LocalAuthenticator>,
    data_dir: PathBuf,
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

fn setup_profiles_dir(root: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let profiles = root.join("profiles");
    let sim_dir = profiles.join("ha-router-sim");
    std::fs::create_dir_all(&sim_dir)?;
    std::fs::write(
        profiles.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  ha-router-sim:\n    level: simulateur\n",
    )?;
    std::fs::write(sim_dir.join("profil.yaml"), ROUTER_PROFILE_YAML)?;
    Ok(profiles)
}

async fn start_router_sim(name: &str) -> Result<SimulatorHandle, Box<dyn Error>> {
    let mut cfg = ConfigSimulator::new_j2(
        name,
        Authentication::Password {
            user: env!("CARGO_PKG_NAME").to_owned(),
            password: env!("CARGO_PKG_VERSION").to_owned(),
        },
    );
    cfg.modules = vec![ModuleYang {
        name: "ha-router".to_owned(),
        revision: "2026-01-01".to_owned(),
        namespace_names: ROUTER_MODULE_NS.to_owned(),
        text: ROUTER_MODULE_YANG.to_owned(),
    }];
    Ok(Simulator::start(cfg).await?)
}

async fn build_three_node_ha_cluster(root: &Path) -> Result<Vec<HaNode>, Box<dyn Error>> {
    let profiles = setup_profiles_dir(root)?;
    let pki = TestPki::generate()?;
    let ports = reserve_ports(3)?;
    let pairs: Vec<PairConfigure> = ports
        .iter()
        .enumerate()
        .map(|(idx, port)| PairConfigure {
            id: idx as u64 + 1,
            address: format!("127.0.0.1:{port}"),
            name: "ha-cluster".to_owned(),
        })
        .collect();

    let mut servers = Vec::with_capacity(3);
    for idx in 0..3 {
        let id = idx as u64 + 1;
        let data_dir = root.join(format!("node-{id}-data"));
        let cache_dir = root.join(format!("node-{id}-schemas"));
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(&cache_dir)?;
        let server = Arc::new(Server::open(&Configuration {
            data: data_dir.clone(),
            cache_schemas: cache_dir,
            profiles: profiles.clone(),
            ..Configuration::default()
        })?);
        let users_base = Arc::new(RwLock::new(sync_users_at_boot(
            &server.shared_store(),
            &data_dir.join("utilisateurs.json"),
        )?));
        let authenticator = Arc::new(
            LocalAuthenticator::try_new(
                Arc::clone(&users_base),
                Vec::new(),
                Duration::from_secs(60),
                2,
            )?
            .with_external_reload(store_reload_hook(server.shared_store())),
        );
        server.attach_user_authenticator(users_base, Arc::clone(&authenticator));
        servers.push((id, data_dir, server, authenticator));
    }

    // Start all 3 OpenRaft nodes concurrently so node 1 can reach quorum during bootstrap.
    let mut join_set = tokio::task::JoinSet::new();
    for (idx, (id, data_dir, server, authenticator)) in servers.into_iter().enumerate() {
        let certs = pki.issue_certs()?;
        let address = pairs[idx].address.clone();
        let all_pairs = pairs.clone();
        join_set.spawn(async move {
            let schemas: Arc<dyn SchemasProvider + Send + Sync> = server.clone();
            let weak_srv = Arc::downgrade(&server);
            let on_applied: Arc<dyn Fn(nos_store::engine::CommitNumber) + Send + Sync> =
                Arc::new(move |_| {
                    if let Some(srv) = weak_srv.upgrade() {
                        srv.reload_replicated_state();
                    }
                });
            let config = ConfigNode {
                cluster: ConfigCluster {
                    cluster_name: "ha-cluster".to_owned(),
                    node_id: id,
                    address,
                    pairs: all_pairs,
                    certificates: certs,
                    folder_raft: Some(data_dir.join("raft")),
                    timeouts: RaftTimeouts {
                        heartbeat: Duration::from_millis(60),
                        election_min: Duration::from_millis(200),
                        election_max: Duration::from_millis(400),
                        write_timeout: Duration::from_secs(5),
                        network_timeout: Duration::from_secs(5),
                    },
                    log_bytes_cap: None,
                },
                max_protocol: 1,
                create: id == 1,
            };
            let cluster = Arc::new(
                ClusterNode::start_with_schemas(
                    config,
                    server.shared_store(),
                    Some(schemas),
                    Some(on_applied),
                    Arc::new(HaLeaderTasks {
                        server: Arc::clone(&server),
                    }),
                    Arc::new(NoopAlarms),
                )
                .await
                .map_err(|e| e.to_string())?,
            );
            server.attach_cluster_node(Arc::clone(&cluster));
            Ok::<HaNode, String>(HaNode {
                id,
                server,
                cluster,
                authenticator,
                data_dir,
            })
        });
    }

    let mut nodes = Vec::with_capacity(3);
    while let Some(res) = join_set.join_next().await {
        nodes.push(res??);
    }
    nodes.sort_by_key(|n| n.id);
    Ok(nodes)
}

async fn wait_for_ready_leader(nodes: &[HaNode]) -> Result<usize, Box<dyn Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < deadline {
        if let Some(idx) = nodes
            .iter()
            .position(|n| n.cluster.status().role == Role::Leader && n.cluster.token().is_ok())
        {
            return Ok(idx);
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    Err("timed out waiting for an active ready leader".into())
}

async fn wait_all_caught_up(nodes: &[HaNode], min_commit: u64) -> Result<(), Box<dyn Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < deadline {
        if nodes
            .iter()
            .all(|n| n.cluster.status().last_applied.0 >= min_commit)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    Err(format!("followers did not reach commit {min_commit} in time").into())
}

fn desired_router_tree(
    schema: &Arc<nos_yang::context::YangContext>,
    hostname: &str,
    asn: u32,
) -> Result<DataTree, Box<dyn Error>> {
    let mut tree = DataTree::new(Arc::clone(schema));
    tree.define_text(&DataPath::parse("/ha-router:router/hostname")?, hostname)?;
    tree.define_text(
        &DataPath::parse("/ha-router:router/bgp-asn")?,
        &asn.to_string(),
    )?;
    Ok(tree)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_failover_southbound_fencing_and_user_replication() -> Result<(), Box<dyn Error>>
{
    let root = std::env::temp_dir().join(format!(
        "nos-f5-ha-failover-{}-{}",
        std::process::id(),
        nos_server::assembly::now().0
    ));
    std::fs::create_dir_all(&root)?;

    let pe1 = start_router_sim("pe1").await?;
    let pe2 = start_router_sim("pe2").await?;
    let mut nodes = build_three_node_ha_cluster(&root).await?;

    // 1. Register PE-1 & PE-2 on Leader, sync-from, and deploy an atomic 2-router transaction.
    let leader_idx = wait_for_ready_leader(&nodes).await?;
    let leader_id = nodes[leader_idx].id;
    let pe1_id = DeviceId::new("pe1")?;
    let pe2_id = DeviceId::new("pe2")?;

    for (dev_id, sim) in [(&pe1_id, &pe1), (&pe2_id, &pe2)] {
        let dev = Device::new(
            dev_id.as_str(),
            &sim.address().ip().to_string(),
            "ha-router-sim",
            CredentialsSource::Environment {
                user: "CARGO_PKG_NAME".to_owned(),
                password: "CARGO_PKG_VERSION".to_owned(),
            },
            &sim.fingerprint_host_key(),
        )?
        .with_port(sim.address().port());
        nodes[leader_idx].server.add_device(dev, "admin").await?;
        nodes[leader_idx].server.sync_from(dev_id, "admin").await?;
    }

    let pe1_schema = nodes[leader_idx].server.models(&pe1_id).await?;
    let pe2_schema = nodes[leader_idx].server.models(&pe2_id).await?;
    let plan1 = nodes[leader_idx]
        .server
        .schedule_transaction(
            vec![
                (
                    pe1_id.clone(),
                    ModificationTarget::Wanted(desired_router_tree(
                        &pe1_schema,
                        "pe1-ha-v1",
                        65001,
                    )?),
                ),
                (
                    pe2_id.clone(),
                    ModificationTarget::Wanted(desired_router_tree(
                        &pe2_schema,
                        "pe2-ha-v1",
                        65002,
                    )?),
                ),
            ],
            None,
            None,
        )
        .await?;
    let report1 = nodes[leader_idx]
        .server
        .apply_transaction(&plan1, Some(plan1.fingerprint), "deploy v1", "admin")
        .await?;
    let applied_v1 = match report1.outcome {
        nos_txn::transaction::TransactionResult::WasApplied { version } => version.0,
        other => return Err(format!("unexpected v1 outcome: {other:?}").into()),
    };

    wait_all_caught_up(&nodes, applied_v1).await?;

    // Verify Followers hydrated device schemas & configs from replicated Store without running sync-from!
    for (idx, node) in nodes.iter().enumerate() {
        if idx == leader_idx {
            continue;
        }
        let follower_pe1 = node
            .server
            .read_config(&pe1_id, None)
            .await?
            .ok_or("follower missing replicated pe1 config")?;
        let xml = nos_data::codec_xml::encoder_xml(
            &follower_pe1,
            &nos_data::codec_xml::EncodingOptions::default(),
        );
        assert!(xml.contains("pe1-ha-v1"), "follower xml: {xml}");
    }

    // 2. Deterministic Southbound Fencing Token test:
    //    Evict Leader L1 (transfer leadership to another voter, bumping term T -> T+1) right when
    //    L1 attempts to send southbound `<commit/>` to PE-1/PE-2, proving zero split-brain commit!
    let target_voter = nodes
        .iter()
        .find(|n| n.id != leader_id)
        .map(|n| n.id)
        .ok_or("missing follower voter")?;
    let plan_fenced = nodes[leader_idx]
        .server
        .schedule_transaction(
            vec![
                (
                    pe1_id.clone(),
                    ModificationTarget::Wanted(desired_router_tree(
                        &pe1_schema,
                        "pe1-split-brain-forbidden",
                        65999,
                    )?),
                ),
                (
                    pe2_id.clone(),
                    ModificationTarget::Wanted(desired_router_tree(
                        &pe2_schema,
                        "pe2-split-brain-forbidden",
                        65999,
                    )?),
                ),
            ],
            None,
            None,
        )
        .await?;

    let evicted_once = Arc::new(AtomicBool::new(false));
    let cluster_for_hook = Arc::clone(&nodes[leader_idx].cluster);
    let hook_flag = Arc::clone(&evicted_once);
    let rt_handle = tokio::runtime::Handle::current();
    let seen_ops = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_ops_hook = Arc::clone(&seen_ops);
    nodes[leader_idx]
        .server
        .set_pre_southbound_write_hook(Some(Arc::new(move |op| {
            seen_ops_hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(op.to_owned());
            if matches!(op, "commit" | "confirmed-commit")
                && !hook_flag.swap(true, Ordering::AcqRel)
            {
                let cluster = Arc::clone(&cluster_for_hook);
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                rt_handle.spawn(async move {
                    let _ = cluster.transfer_leadership(Some(target_voter)).await;
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                    while cluster.status().role == Role::Leader
                        && tokio::time::Instant::now() < deadline
                    {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    let _ = tx.send(());
                });
                let _ = rx.recv_timeout(Duration::from_secs(4));
            }
        })));

    let stale_outcome = nodes[leader_idx]
        .server
        .apply_transaction(
            &plan_fenced,
            Some(plan_fenced.fingerprint),
            "stale leader attempt",
            "admin",
        )
        .await;
    nodes[leader_idx].server.set_pre_southbound_write_hook(None);

    assert!(
        stale_outcome.is_err(),
        "evicted leader must abort southbound commit when lease/term changes"
    );
    let err_msg = stale_outcome
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        err_msg.contains("southbound leader fence rejected"),
        "expected fencing rejection, got: {err_msg}"
    );
    // Verify simulator running configs were NOT mutated by the evicted leader!
    let pe1_running_xml = pe1.config(Datastore::Running).serialize();
    let pe2_running_xml = pe2.config(Datastore::Running).serialize();
    assert!(
        pe1_running_xml.contains("pe1-ha-v1") && !pe1_running_xml.contains("split-brain-forbidden"),
        "PE-1 running corrupted: {pe1_running_xml}"
    );
    assert!(
        pe2_running_xml.contains("pe2-ha-v1") && !pe2_running_xml.contains("split-brain-forbidden"),
        "PE-2 running corrupted: {pe2_running_xml}"
    );

    // 3. New Leader L2 deploys v2 cleanly AND replicates UserBase (`"aaa/users_v1"`).
    let leader2_idx = wait_for_ready_leader(&nodes).await?;
    assert_ne!(
        nodes[leader2_idx].id, leader_id,
        "leadership must have moved to a new voter"
    );

    // Follower must refuse user creation!
    assert!(
        nodes[leader_idx]
            .server
            .add_user("forbidden-on-follower", "secret-valide-12345")
            .await
            .is_err(),
        "follower must reject user mutations"
    );

    // Leader L2 creates user, attaches SSH public key, and rotates password.
    let ssh_pubkey =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti ha@nos";
    nodes[leader2_idx]
        .server
        .add_user("ha-netops", "initial-secret-12345")
        .await?;
    nodes[leader2_idx]
        .server
        .add_user_key("ha-netops", ssh_pubkey)
        .await?;
    nodes[leader2_idx]
        .server
        .change_user_password("ha-netops", "rotated-secret-67890")
        .await?;

    // Leader L2 also deploys v2 to PE-1 & PE-2 using its hydrated cache!
    let l2_pe1_schema = nodes[leader2_idx].server.models(&pe1_id).await?;
    let l2_pe2_schema = nodes[leader2_idx].server.models(&pe2_id).await?;
    let plan2 = nodes[leader2_idx]
        .server
        .schedule_transaction(
            vec![
                (
                    pe1_id.clone(),
                    ModificationTarget::Wanted(desired_router_tree(
                        &l2_pe1_schema,
                        "pe1-ha-v2",
                        65101,
                    )?),
                ),
                (
                    pe2_id.clone(),
                    ModificationTarget::Wanted(desired_router_tree(
                        &l2_pe2_schema,
                        "pe2-ha-v2",
                        65102,
                    )?),
                ),
            ],
            None,
            None,
        )
        .await?;
    let report2 = nodes[leader2_idx]
        .server
        .apply_transaction(&plan2, Some(plan2.fingerprint), "deploy v2", "ha-netops")
        .await?;
    let applied_v2 = match report2.outcome {
        nos_txn::transaction::TransactionResult::WasApplied { version } => version.0,
        other => return Err(format!("unexpected v2 outcome: {other:?}").into()),
    };
    wait_all_caught_up(&nodes, applied_v2).await?;

    // Verify no plaintext secret ever entered `"aaa/users_v1"`!
    let annex_bytes = nodes[leader2_idx]
        .server
        .shared_store()
        .read_annex(USERS_ANNEX_KEY)?
        .ok_or("missing aaa/users_v1 annex")?;
    let annex_text = String::from_utf8_lossy(&annex_bytes);
    assert!(annex_text.contains("$argon2id$"));
    assert!(!annex_text.contains("initial-secret-12345"));
    assert!(!annex_text.contains("rotated-secret-67890"));

    // 4. Stop L2 abruptly and verify surviving Leader L3 immediately authenticates `"ha-netops"`!
    let stopped_l2 = nodes.remove(leader2_idx);
    stopped_l2.cluster.stop_shared().await?;

    let leader3_idx = wait_for_ready_leader(&nodes).await?;
    let client_ip: IpAddr = "127.0.0.1".parse()?;
    assert!(
        nodes[leader3_idx]
            .authenticator
            .verify_password(
                "ha-netops",
                "initial-secret-12345",
                client_ip,
                Listener::Restconf
            )
            .is_err(),
        "old password must be rejected after replicated rotation"
    );
    assert!(
        nodes[leader3_idx]
            .authenticator
            .verify_password(
                "ha-netops",
                "rotated-secret-67890",
                client_ip,
                Listener::Restconf
            )
            .is_ok(),
        "rotated password must authenticate immediately on surviving leader"
    );
    assert!(
        nodes[leader3_idx]
            .authenticator
            .verify_public_key("ha-netops", ssh_pubkey, client_ip, Listener::Cli)
            .is_ok(),
        "replicated SSH public key must authenticate immediately on surviving leader"
    );
    let disk_users = UserBase::open(&nodes[leader3_idx].data_dir.join("utilisateurs.json"))?;
    assert_eq!(disk_users.list_entries(), vec!["ha-netops".to_owned()]);

    // Clean shutdown of remaining nodes and simulators.
    for node in nodes {
        node.cluster.stop_shared().await?;
    }
    pe1.stop().await;
    pe2.stop().await;
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
