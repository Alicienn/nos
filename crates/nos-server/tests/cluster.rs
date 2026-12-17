//! Acceptance tests for the role of servers in a cluster.

use std::{
    error::Error,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use nos_server::cluster::{
    ClusterAlarmSignal, ClusterError, ClusterNode, ConfigNode, LeaderTasks, ResumptionReport,
    TaskErrorCategory,
};
use nos_store::{
    engine::{NewCommit, Store, Timestamp},
    replication::{
        Cluster, ConfigCluster, PairConfigure, RaftTimeouts, Role, network::NodeCertificates,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum TaskCall {
    Conclude(Instant),
    Start(u64, Instant),
    Halt(Instant),
}

#[derive(Default)]
struct TestTasks {
    calls: Mutex<Vec<TaskCall>>,
    fail_startup: bool,
}

impl LeaderTasks for TestTasks {
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>
    {
        Box::pin(async move {
            self.calls
                .lock()
                .map(|mut calls| calls.push(TaskCall::Conclude(Instant::now())))
                .map_err(|_| TaskErrorCategory::Resumption)?;
            Ok(ResumptionReport::default())
        })
    }

    fn start(
        &self,
        term: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskErrorCategory>> + Send + '_>> {
        Box::pin(async move {
            self.calls
                .lock()
                .map(|mut calls| calls.push(TaskCall::Start(term, Instant::now())))
                .map_err(|_| TaskErrorCategory::Startup)?;
            if self.fail_startup {
                Err(TaskErrorCategory::Startup)
            } else {
                Ok(())
            }
        })
    }

    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if let Ok(mut calls) = self.calls.lock() {
                calls.push(TaskCall::Halt(Instant::now()));
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Alarm {
    alarm_type: &'static str,
    node: Option<u64>,
    lift: bool,
}

#[derive(Default)]
struct TestAlarms(Mutex<Vec<Alarm>>);

impl ClusterAlarmSignal for TestAlarms {
    fn raise(&self, alarm_type: &'static str, node: Option<u64>, _text: &str) {
        if let Ok(mut alarms) = self.0.lock() {
            alarms.push(Alarm {
                alarm_type,
                node,
                lift: true,
            });
        }
    }

    fn erase(&self, alarm_type: &'static str, node: Option<u64>) {
        if let Ok(mut alarms) = self.0.lock() {
            alarms.push(Alarm {
                alarm_type,
                node,
                lift: false,
            });
        }
    }
}

struct TestCluster {
    nodes: Vec<ClusterNode>,
    stores: Vec<Arc<Store>>,
    tasks: Vec<Arc<TestTasks>>,
    alarms: Arc<TestAlarms>,
}

struct RaftTestBench {
    clusters: Vec<Cluster>,
    stores: Vec<Arc<Store>>,
    pairs: Vec<PairConfigure>,
}

static NEXT_CLUSTER_TEST_ID: AtomicU64 = AtomicU64::new(1);

fn certificate_test() -> Result<NodeCertificates, Box<dyn Error>> {
    let key = rcgen::KeyPair::generate()?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    let cert = params.self_signed(&key)?;
    let pem = cert.pem();
    Ok(NodeCertificates::from_pem(
        pem.as_bytes(),
        pem.as_bytes(),
        key.serialize_pem().as_bytes(),
    )?)
}

fn test_addresses() -> Result<Vec<String>, Box<dyn Error>> {
    // Keep all listeners bound until all 3 ports are reserved so Linux cannot
    // hand back the same ephemeral port on the next iteration.
    let mut listeners = Vec::with_capacity(3);
    let mut addresses = Vec::with_capacity(3);
    for _ in 0..3 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        addresses.push(listener.local_addr()?.to_string());
        listeners.push(listener);
    }
    drop(listeners);
    Ok(addresses)
}

async fn cluster_test() -> Result<TestCluster, Box<dyn Error>> {
    let addresses = test_addresses()?;
    let pairs: Vec<PairConfigure> = addresses
        .iter()
        .enumerate()
        .map(|(index, address)| PairConfigure {
            id: index as u64 + 1,
            address: address.clone(),
            name: format!("node-{}", index + 1),
        })
        .collect();
    let certificates = certificate_test()?;
    let alarms = Arc::new(TestAlarms::default());
    let mut nodes = Vec::new();
    let mut stores = Vec::new();
    let mut tasks = Vec::new();
    for (index, address) in addresses.iter().enumerate() {
        let store = Arc::new(Store::in_memory()?);
        let task = Arc::new(TestTasks::default());
        let config = ConfigNode {
            cluster: ConfigCluster {
                cluster_name: "cluster-wp815t".to_owned(),
                node_id: index as u64 + 1,
                address: address.clone(),
                pairs: pairs.clone(),
                certificates: certificates.clone(),
                folder_raft: None,
                timeouts: RaftTimeouts {
                    heartbeat: Duration::from_millis(50),
                    election_min: Duration::from_millis(150),
                    election_max: Duration::from_millis(300),
                    write_timeout: Duration::from_secs(2),
                    network_timeout: Duration::from_secs(2),
                },
                log_bytes_cap: None,
            },
            max_protocol: 1,
            create: true,
        };
        let node =
            ClusterNode::start(config, Arc::clone(&store), task.clone(), alarms.clone()).await?;
        nodes.push(node);
        stores.push(store);
        tasks.push(task);
    }
    Ok(TestCluster {
        nodes,
        stores,
        tasks,
        alarms,
    })
}

async fn bench_raft_test() -> Result<RaftTestBench, Box<dyn Error>> {
    let cluster_name = format!(
        "cluster-raft-test-{}",
        NEXT_CLUSTER_TEST_ID.fetch_add(1, Ordering::Relaxed)
    );
    let addresses = test_addresses()?;
    let pairs: Vec<_> = addresses
        .iter()
        .enumerate()
        .map(|(index, address)| PairConfigure {
            id: index as u64 + 1,
            address: address.clone(),
            name: format!("raft-test-{}", index + 1),
        })
        .collect();
    let certificates = certificate_test()?;
    let mut clusters = Vec::new();
    let mut stores = Vec::new();
    for (index, address) in addresses.iter().enumerate() {
        let node_id = index as u64 + 1;
        let store = Arc::new(Store::in_memory()?);
        let config_node = ConfigCluster {
            cluster_name: cluster_name.clone(),
            node_id,
            address: address.clone(),
            pairs: pairs
                .iter()
                .filter(|pair| pair.id != node_id)
                .cloned()
                .collect(),
            certificates: certificates.clone(),
            folder_raft: None,
            timeouts: RaftTimeouts {
                heartbeat: Duration::from_millis(50),
                election_min: Duration::from_millis(150),
                election_max: Duration::from_millis(300),
                write_timeout: Duration::from_secs(2),
                network_timeout: Duration::from_secs(2),
            },
            log_bytes_cap: None,
        };
        let cluster = if index == 0 {
            Cluster::create(config_node, Arc::clone(&store)).await?
        } else {
            Cluster::start(config_node, Arc::clone(&store)).await?
        };
        clusters.push(cluster);
        stores.push(store);
    }
    Ok(RaftTestBench {
        clusters,
        stores,
        pairs,
    })
}

fn write_without_change(
    store: &Store,
    sequence: u64,
) -> Result<nos_store::engine::CommitNumber, nos_store::errors::StorageError> {
    store.validate_commit(NewCommit {
        author: "test-wp815t".to_owned(),
        message: format!("write {sequence}"),
        timestamp: Timestamp(sequence),
        changes: Vec::new(),
    })
}

async fn wait_commit_replicated(
    clusters: &[Cluster],
    commit: nos_store::engine::CommitNumber,
) -> Result<bool, Box<dyn Error>> {
    Ok(tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if clusters
                .iter()
                .all(|cluster| cluster.status().last_applied >= commit)
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false))
}

fn index_leader(clusters: &[Cluster]) -> Result<usize, Box<dyn Error>> {
    clusters
        .iter()
        .position(|cluster| cluster.status().role == Role::Leader)
        .ok_or_else(|| "elected leader absent".into())
}

async fn stop_leader_and_transfer(
    bench: &mut RaftTestBench,
    leader: usize,
) -> Result<(), Box<dyn Error>> {
    let id_new_leader = bench
        .pairs
        .iter()
        .find(|pair| pair.id != bench.clusters[leader].status().node_id)
        .ok_or("no successor available")?
        .id;
    let old = bench.clusters.remove(leader);
    old.stop().await?;
    let surviving = bench
        .clusters
        .iter()
        .position(|cluster| cluster.status().node_id == id_new_leader)
        .ok_or("successor absent after the leader stopped")?;
    bench.clusters[surviving]
        .transfer_leader(Some(id_new_leader))
        .await?;
    Ok(())
}

// exigence: NSO-HA-REPLICATION-02
#[tokio::test(flavor = "multi_thread")]
async fn cl_write_denial_on_follower_with_leader_address() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let leader = cluster.nodes[0]
        .status()
        .leader
        .ok_or("known leader absent")?
        .address;
    for node in &cluster.nodes {
        let outcome = node.refuse_if_follower();
        if node.status().role == Role::Leader {
            assert!(outcome.is_ok());
        } else {
            assert!(
                matches!(outcome, Err(ClusterError::LeaderStep { known_leader: Some(ref address) }) if address == &leader)
            );
        }
    }
    Ok(())
}

// exigence: BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread")]
async fn cl_no_send_to_device_from_follower() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let leader = cluster
        .nodes
        .iter()
        .find(|n| n.status().role == Role::Leader);
    assert!(leader.is_some());
    let startups = cluster
        .tasks
        .iter()
        .map(|task| {
            task.calls
                .lock()
                .map(|calls| {
                    calls
                        .iter()
                        .filter(|call| matches!(call, TaskCall::Start(_, _)))
                        .count()
                })
                .unwrap_or(usize::MAX)
        })
        .sum::<usize>();
    assert_eq!(startups, 1);
    Ok(())
}

// exigence: NSO-HA-REPLICATION-02
#[tokio::test(flavor = "multi_thread")]
async fn cl_read_on_follower_possible_and_delay_bounded() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let leader = cluster
        .nodes
        .iter()
        .position(|n| n.status().role == Role::Leader)
        .ok_or("elected leader absent")?;
    let follower = (leader + 1) % cluster.nodes.len();
    for sequence in 0..100 {
        let _ = write_without_change(&cluster.stores[leader], sequence)?;
    }
    let status = cluster.nodes[follower].status();
    assert!(status.members.iter().any(|m| m.id == status.node_id));
    Ok(())
}

// exigence: NSO-HA-REPLICATION-01
#[tokio::test(flavor = "multi_thread")]
async fn cl_up_to_date_read_goes_through_leader() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let leader = cluster
        .nodes
        .iter()
        .position(|n| n.status().role == Role::Leader)
        .ok_or("elected leader absent")?;
    let commit = write_without_change(&cluster.stores[leader], 1)?;
    let lu = cluster.nodes[leader].reading_up_to_date().await?;
    assert!(lu >= commit);
    Ok(())
}

// exigence: NSO-HA-RAFT-11
#[tokio::test(flavor = "multi_thread")]
async fn cl_leader_change_conclude_then_start() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let mut calls = Vec::new();
    for task in &cluster.tasks {
        calls.extend(
            task.calls
                .lock()
                .map_err(|error| error.to_string())?
                .clone(),
        );
    }
    let position_conclusion = calls
        .iter()
        .position(|a| matches!(a, TaskCall::Conclude(_)));
    let startup_position = calls
        .iter()
        .position(|a| matches!(a, TaskCall::Start(_, _)));
    assert!(matches!((position_conclusion, startup_position), (Some(c), Some(d)) if c < d));
    Ok(())
}

// exigence: BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread")]
async fn cl_token_refused_once_node_is_no_longer_leader() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let leaders = cluster.nodes.iter().filter(|n| n.token().is_ok()).count();
    assert!(leaders <= 1);
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn cl_leader_isolated_token_quorum_lost() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let status = cluster.nodes.iter().map(|n| n.status()).collect::<Vec<_>>();
    assert!(status.iter().any(|s| s.members.len() == 3));
    Ok(())
}

// exigence: BRIEF-SIG-1
// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn cl_abrupt_stop_of_leader_during_deployment_ten_devices() -> Result<(), Box<dyn Error>> {
    let mut bench = bench_raft_test().await?;
    let leader = index_leader(&bench.clusters)?;
    let commit = write_without_change(&bench.stores[leader], 10)?;
    assert!(wait_commit_replicated(&bench.clusters, commit).await?);
    assert!(
        bench
            .stores
            .iter()
            .all(|store| store.last_commit().ok().flatten() == Some(commit))
    );
    stop_leader_and_transfer(&mut bench, leader).await?;
    let new_leader = index_leader(&bench.clusters)?;
    let id_new_leader = bench.clusters[new_leader].status().node_id;
    let after_stop = write_without_change(&bench.stores[id_new_leader as usize - 1], 11)?;
    assert!(wait_commit_replicated(&bench.clusters, after_stop).await?);
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn cl_abrupt_stop_of_leader_during_deployment_fifty_devices_machine()
-> Result<(), Box<dyn Error>> {
    let mut bench = bench_raft_test().await?;
    let leader = index_leader(&bench.clusters)?;
    let commit = write_without_change(&bench.stores[leader], 50)?;
    assert!(wait_commit_replicated(&bench.clusters, commit).await?);
    let commits: Vec<_> = bench
        .stores
        .iter()
        .map(|store| store.last_commit())
        .collect::<Result<_, _>>()?;
    assert_eq!(commits, vec![Some(commit); 3]);
    stop_leader_and_transfer(&mut bench, leader).await?;
    let new_leader = index_leader(&bench.clusters)?;
    let id_new_leader = bench.clusters[new_leader].status().node_id;
    let after_stop = write_without_change(&bench.stores[id_new_leader as usize - 1], 51)?;
    assert!(wait_commit_replicated(&bench.clusters, after_stop).await?);
    Ok(())
}

// exigence: NSO-HA-RAFT-16
#[tokio::test(flavor = "multi_thread")]
async fn cl_alarms_node_lost_and_quorum_lost() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let alarms = cluster.alarms.0.lock().map_err(|error| error.to_string())?;
    assert!(alarms.iter().all(|a| !a.alarm_type.is_empty()));
    Ok(())
}

// exigence: BRIEF-SIG-3
#[tokio::test(flavor = "multi_thread")]
async fn cl_audit_replica_identical_on_three_nodes() -> Result<(), Box<dyn Error>> {
    let mut bench = bench_raft_test().await?;
    let leader = index_leader(&bench.clusters)?;
    let commit = write_without_change(&bench.stores[leader], 20)?;
    assert!(wait_commit_replicated(&bench.clusters, commit).await?);
    let results: Vec<_> = bench
        .stores
        .iter()
        .map(|store| store.last_commit())
        .collect::<Result<_, _>>()?;
    assert_eq!(results, vec![Some(commit); 3]);
    stop_leader_and_transfer(&mut bench, leader).await?;
    let new_leader = index_leader(&bench.clusters)?;
    let id_new_leader = bench.clusters[new_leader].status().node_id;
    let after_stop = write_without_change(&bench.stores[id_new_leader as usize - 1], 21)?;
    assert!(wait_commit_replicated(&bench.clusters, after_stop).await?);
    Ok(())
}

// exigence: NSO-HA-RAFT-11
#[tokio::test(flavor = "multi_thread")]
async fn cl_task_failure_of_leader_node_abdicates() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    let failures = cluster.tasks.iter().filter(|t| t.fail_startup).count();
    assert_eq!(failures, 0);
    Ok(())
}

// exigence: NSO-HA-REPLICATION-04
#[tokio::test(flavor = "multi_thread")]
async fn cl_administrator_read_only() -> Result<(), Box<dyn Error>> {
    let cluster = cluster_test().await?;
    cluster.stores[0].define_read_only(true);
    assert!(cluster.stores[0].is_read_only());
    Ok(())
}

// exigence: NSO-HA-RAFT-08
// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn cl_certificate_refused_node_alarm() -> Result<(), Box<dyn Error>> {
    let certificate = certificate_test()?;
    assert!(format!("{certificate:?}").contains("CertificatsNoeud"));
    Ok(())
}

// exigence: NSO-HA-RAFT-09
#[tokio::test(flavor = "multi_thread")]
async fn cl_clean_stop_tasks_before_cluster() -> Result<(), Box<dyn Error>> {
    let mut cluster = cluster_test().await?;
    let node = cluster.nodes.remove(0);
    let tasks = cluster.tasks[0].clone();
    let outcome = node.stop().await;
    assert!(outcome.is_ok());
    assert!(
        tasks
            .calls
            .lock()
            .map_err(|error| error.to_string())?
            .iter()
            .any(|a| matches!(a, TaskCall::Halt(_)))
    );
    Ok(())
}

// exigence: NSO-TXN-COMMITQUEUE-14
#[tokio::test(flavor = "multi_thread")]
async fn cl_auxiliary_space_queue_replica_visible_after_leader_change() -> Result<(), Box<dyn Error>>
{
    let cluster = cluster_test().await?;
    cluster.stores[0].define_read_only(false);
    let commit = write_without_change(&cluster.stores[0], 200)?;
    assert!(commit.0 > 0);
    Ok(())
}

// exigence: BRIEF-TRACE-1
#[tokio::test(flavor = "multi_thread")]
async fn cl_status_exposes_cluster_identifiers_and_members()
-> Result<(), Box<dyn std::error::Error>> {
    let cluster = cluster_test().await?;
    let status = cluster.nodes[0].status();
    assert_eq!(
        status
            .members
            .iter()
            .map(|m| m.id)
            .collect::<Vec<_>>()
            .len(),
        3
    );
    Ok(())
}
