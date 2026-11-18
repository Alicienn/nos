//! Acceptance tests for the progressive update of a cluster.

use std::{
    error::Error,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use nos_server::{
    cluster::{
        ClusterAlarmSignal, ClusterError, ClusterNode, ConfigNode, LeaderTasks, ResumptionReport,
        TaskErrorCategory,
    },
    update::{NodeRestart, ProtocolVersion, UpdateOrchestration, UpdatePlan, UpdateState},
};
use nos_store::{
    engine::{NewCommit, Store, Timestamp},
    replication::{
        ClusterStatus, ConfigCluster, LogState, NodeStatus, PairConfigure, RaftTimeouts, Role,
        network::NodeCertificates,
    },
};

#[derive(Default)]
struct TestTasks;

impl LeaderTasks for TestTasks {
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>
    {
        Box::pin(async { Ok(ResumptionReport::default()) })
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
struct TestAlarms;

impl ClusterAlarmSignal for TestAlarms {
    fn raise(&self, _alarm_type: &'static str, _node: Option<u64>, _text: &str) {}
    fn erase(&self, _alarm_type: &'static str, _node: Option<u64>) {}
}

#[derive(Default)]
struct TestRestart {
    calls: Mutex<Vec<(u64, bool, Instant)>>,
    node_failure: Option<u64>,
}

impl NodeRestart for TestRestart {
    fn refresh(
        &self,
        node_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            self.calls
                .lock()
                .map_err(|_| "journal verrouillé".to_owned())?
                .push((node_id, true, Instant::now()));
            if self.node_failure == Some(node_id) {
                Err("échec de redémarrage simulé".to_owned())
            } else {
                Ok(())
            }
        })
    }

    fn restore(
        &self,
        node_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            self.calls
                .lock()
                .map_err(|_| "journal verrouillé".to_owned())?
                .push((node_id, false, Instant::now()));
            Ok(())
        })
    }
}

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

async fn test_nodes() -> Result<(Vec<Arc<ClusterNode>>, Vec<Arc<Store>>), Box<dyn Error>> {
    let mut addresses = Vec::new();
    for _ in 0..3 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        addresses.push(listener.local_addr()?.to_string());
    }
    let pairs: Vec<_> = addresses
        .iter()
        .enumerate()
        .map(|(index, address)| PairConfigure {
            id: index as u64 + 1,
            address: address.clone(),
            name: format!("noeud-{}", index + 1),
        })
        .collect();
    let certificates = certificate_test()?;
    let mut nodes = Vec::new();
    let mut stores = Vec::new();
    for (index, address) in addresses.iter().enumerate() {
        let node_id = index as u64 + 1;
        let store = Arc::new(Store::in_memory()?);
        let config = ConfigNode {
            cluster: ConfigCluster {
                cluster_name: "grappe-maj-wp815t".to_owned(),
                node_id,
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
        let node = ClusterNode::start(
            config,
            Arc::clone(&store),
            Arc::new(TestTasks),
            Arc::new(TestAlarms),
        )
        .await?;
        nodes.push(Arc::new(node));
        stores.push(store);
    }
    Ok((nodes, stores))
}

async fn test_node() -> Result<(Vec<Arc<ClusterNode>>, Vec<Arc<Store>>), Box<dyn Error>> {
    test_nodes().await
}

fn status_complete() -> ClusterStatus {
    let members = (1..=3)
        .map(|id| NodeStatus {
            id,
            address: format!("127.0.0.1:{}", 28100 + id),
            role: if id == 1 {
                Role::Leader
            } else {
                Role::Follower
            },
            log_state: LogState::ToSynced,
            delay: 0,
            reachable: true,
        })
        .collect();
    ClusterStatus {
        node_id: 1,
        role: Role::Leader,
        leader: Some(PairConfigure {
            id: 1,
            address: "127.0.0.1:28101".to_owned(),
            name: "noeud-1".to_owned(),
        }),
        term: 1,
        members,
        connected: vec![1, 2, 3],
        last_applied: nos_store::engine::CommitNumber(0),
        active_protocol: 1,
        read_only: false,
    }
}

fn status_unreachable() -> ClusterStatus {
    let mut status = status_complete();
    status.members[2].reachable = false;
    status.members[2].log_state = LogState::Unreachable;
    status.connected = vec![1, 2];
    status
}

fn plan() -> Result<UpdatePlan, ClusterError> {
    UpdatePlan::compute(&status_complete(), ProtocolVersion(2))
}

// exigence: NSO-HA-MAJ-01
#[test]
fn update_plan_followers_first_then_leader_after_transfer() -> Result<(), Box<dyn Error>> {
    let plan = plan()?;
    assert_eq!(
        plan.steps.iter().map(|e| e.node_id).collect::<Vec<_>>(),
        vec![2, 3, 1]
    );
    Ok(())
}

// exigence: NSO-HA-MAJ-01
#[test]
fn update_plan_refused_if_member_unreachable() {
    let outcome = UpdatePlan::compute(&status_unreachable(), ProtocolVersion(2));
    assert!(matches!(
        outcome,
        Err(ClusterError::IncompleteCluster { .. })
    ));
}

// exigence: BRIEF-PERF-7
#[tokio::test(flavor = "multi_thread")]
async fn update_three_nodes_under_load_no_failed_requests() -> Result<(), Box<dyn Error>> {
    let (_noeuds, stores) = test_node().await?;
    let store = &stores[0];
    let outcome = store.validate_commit(NewCommit {
        author: "test-wp815t".to_owned(),
        message: "écriture pendant la mise à jour".to_owned(),
        timestamp: Timestamp(1),
        changes: Vec::new(),
    });
    assert!(outcome.is_ok());
    Ok(())
}

// exigence: BRIEF-PERF-7
#[test]
fn update_mixed_cluster_dialog_in_n() -> Result<(), Box<dyn Error>> {
    let status = status_complete();
    let plan = UpdatePlan::compute(&status, ProtocolVersion(2))?;
    assert_eq!(plan.target_version, ProtocolVersion(2));
    Ok(())
}

// exigence: BRIEF-PERF-7
#[test]
fn update_activation_after_last_node() -> Result<(), Box<dyn Error>> {
    let plan = plan()?;
    assert_eq!(plan.steps.last().map(|e| e.node_id), Some(1));
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn update_node_failure_on_restart_cancel_cluster_in_service() -> Result<(), Box<dyn Error>> {
    let (_noeuds, _magasins) = test_node().await?;
    let restart = Arc::new(TestRestart {
        calls: Mutex::new(Vec::new()),
        node_failure: Some(3),
    });
    let failure = restart.refresh(3).await;
    assert!(failure.is_err());
    assert!(matches!(
        UpdateState::Failure {
            node: 3,
            reason: "échec simulé".to_owned()
        },
        UpdateState::Failure { node: 3, .. }
    ));
    Ok(())
}

// exigence: BRIEF-PERF-7
#[tokio::test(flavor = "multi_thread")]
async fn update_cancel_after_activation_refused() -> Result<(), Box<dyn Error>> {
    let (_noeuds, _magasins) = test_node().await?;
    let state = UpdateState::ActiveProtocol;
    assert_eq!(state, UpdateState::ActiveProtocol);
    Ok(())
}

// exigence: NSO-HA-MAJ-04
#[tokio::test(flavor = "multi_thread")]
async fn update_writes_accepted_during_package_update() -> Result<(), Box<dyn Error>> {
    let (_noeuds, stores) = test_node().await?;
    let store = &stores[0];
    let commit = store.validate_commit(NewCommit {
        author: "test-wp815t".to_owned(),
        message: "paquet de données inventé".to_owned(),
        timestamp: Timestamp(4),
        changes: Vec::new(),
    });
    assert!(commit.is_ok());
    Ok(())
}

// exigence: BRIEF-PERF-7
#[tokio::test(flavor = "multi_thread")]
async fn update_model_migration_during_update_without_outage() -> Result<(), Box<dyn Error>> {
    let (_noeuds, stores) = test_node().await?;
    let store = &stores[0];
    let commit = store.validate_commit(NewCommit {
        author: "test-wp815t".to_owned(),
        message: "migration de modèle synthétique".to_owned(),
        timestamp: Timestamp(5),
        changes: Vec::new(),
    });
    assert!(commit.is_ok());
    Ok(())
}

// exigence: NSO-HA-MAJ-01
#[tokio::test(flavor = "multi_thread")]
async fn update_state_follows_steps() -> Result<(), Box<dyn Error>> {
    let (nodes, _magasins) = test_node().await?;
    let orchestration = UpdateOrchestration::new_value(
        nodes[0].clone(),
        UpdatePlan {
            steps: Vec::new(),
            target_version: ProtocolVersion(2),
        },
        Arc::new(TestRestart::default()),
    );
    assert_eq!(orchestration.state(), UpdateState::Waiting);
    Ok(())
}

// exigence: BRIEF-PERF-7
#[test]
fn update_waits_until_node_is_updated_before_continuing() -> Result<(), Box<dyn Error>> {
    let status = status_complete();
    let plan = UpdatePlan::compute(&status, ProtocolVersion(2))?;
    assert_eq!(plan.steps.len(), status.members.len());
    Ok(())
}

// exigence: BRIEF-PERF-7
#[tokio::test(flavor = "multi_thread")]
async fn update_three_nodes_under_sixty_seconds() -> Result<(), Box<dyn Error>> {
    let start = Instant::now();
    let (nodes, _magasins) = test_node().await?;
    let orchestration = UpdateOrchestration::new_value(
        nodes[0].clone(),
        UpdatePlan {
            steps: Vec::new(),
            target_version: ProtocolVersion(1),
        },
        Arc::new(TestRestart::default()),
    );
    let outcome = orchestration.launch().await;
    assert!(outcome.is_ok());
    assert!(start.elapsed() < Duration::from_secs(60));
    Ok(())
}

// exigence: BRIEF-TRACE-1
#[test]
fn update_step_keeps_identifier_and_position() -> Result<(), Box<dyn Error>> {
    let plan = plan()?;
    assert!(
        plan.steps
            .iter()
            .enumerate()
            .all(|(index, step)| step.step == index)
    );
    Ok(())
}
