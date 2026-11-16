//! Orchestration of an update node by node without interrupting the cluster.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use nos_store::replication::{LogState, Role, ClusterStatus};

use crate::cluster::{ClusterError, ClusterNode};

/// Target protocol version of the orchestration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtocolVersion(pub u16);

/// Node and position in the restart sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStep {
    /// Identifier of the node to restart.
    pub node_id: u64,
    /// Position of the step, starting from zero.
    pub step: usize,
}

/// Ordered steps for restarting a complete cluster.
#[derive(Debug, Clone)]
pub struct UpdatePlan {
    /// Followers in ascending order, then the leader last.
    pub steps: Vec<NodeStep>,
    /// Version to activate after all nodes have come back synchronized.
    pub target_version: ProtocolVersion,
}

impl UpdatePlan {
    /// Computes a deterministic order and refuses an incomplete cluster or one without a leader.
    pub fn compute(
        status: &ClusterStatus,
        target_version: ProtocolVersion,
    ) -> Result<Self, ClusterError> {
        let unreachable = status
            .members
            .iter()
            .filter(|m| !m.reachable || m.log_state == LogState::Unreachable)
            .map(|m| m.id)
            .collect::<Vec<_>>();
        if !unreachable.is_empty() {
            return Err(ClusterError::IncompleteCluster { unreachable });
        }
        let leader = status
            .members
            .iter()
            .find(|m| m.role == Role::Leader)
            .map(|m| m.id)
            .or_else(|| status.leader.as_ref().map(|m| m.id))
            .ok_or(ClusterError::LeaderStep { known_leader: None })?;
        let mut ids = status
            .members
            .iter()
            .filter(|m| m.id != leader)
            .map(|m| m.id)
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.push(leader);
        let steps = ids
            .into_iter()
            .enumerate()
            .map(|(step, node_id)| NodeStep { node_id, step })
            .collect();
        Ok(Self {
            steps,
            target_version,
        })
    }
}

/// Binary replacement operations provided by the administration tool.
pub trait NodeRestart: Send + Sync {
    /// Installs the target version on the node then restarts it.
    fn refresh(
        &self,
        node_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
    /// Restores the previous version on the node.
    fn restore(
        &self,
        node_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
}

/// Observable state of the update orchestration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateState {
    /// No node has been modified yet.
    Waiting,
    /// A step is in progress.
    NodeInProgress {
        /// Identifier of the restarted member.
        id: u64,
        /// Position in the current plan.
        step: usize,
    },
    /// The new protocol version is activated in the cluster.
    ActiveProtocol,
    /// The orchestration was cancelled and the changes restored.
    WasCancelled,
    /// The step failed.
    Failure {
        /// Node where the failure was observed.
        node: u64,
        /// Cause of the failure, without secrets.
        reason: String,
    },
}

/// Executes a plan sequentially, waiting for each node to catch up.
struct OrchestrationState {
    state: UpdateState,
    modified: Vec<u64>,
    launched: bool,
}

/// Coordinates the successive restart of the members and the final activation.
pub struct UpdateOrchestration {
    node: Arc<ClusterNode>,
    plan: UpdatePlan,
    restart: Arc<dyn NodeRestart>,
    state: Mutex<OrchestrationState>,
}

impl std::fmt::Debug for UpdateOrchestration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchestrationMiseAJour")
            .field("plan", &self.plan)
            .field("etat", &self.state())
            .finish_non_exhaustive()
    }
}

impl UpdateOrchestration {
    /// Creates the orchestration with the local node and the restart mechanism.
    pub fn new_value(
        node: Arc<ClusterNode>,
        plan: UpdatePlan,
        restart: Arc<dyn NodeRestart>,
    ) -> Self {
        Self {
            node,
            plan,
            restart,
            state: Mutex::new(OrchestrationState {
                state: UpdateState::Waiting,
                modified: Vec::new(),
                launched: false,
            }),
        }
    }
    /// Updates each member then activates the common compatible version.
    pub async fn launch(&self) -> Result<(), ClusterError> {
        {
            let mut state = self.state.lock().map_err(|_| ClusterError::QuorumLost)?;
            if state.launched || state.state != UpdateState::Waiting {
                return Err(ClusterError::WasCancelled);
            }
            state.launched = true;
        }
        const NODE_TIMEOUT: Duration = Duration::from_secs(60);
        for step in &self.plan.steps {
            if let Ok(mut state) = self.state.lock() {
                state.state = UpdateState::NodeInProgress {
                    id: step.node_id,
                    step: step.step,
                };
            }
            if !wait_sync(&self.node, step.node_id, NODE_TIMEOUT).await {
                fix_failure(
                    &self.state,
                    step.node_id,
                    "le nœud n'était pas synchronisé avant le redémarrage",
                );
                return Err(ClusterError::NodeNotReturned { id: step.node_id });
            }
            match tokio::time::timeout(NODE_TIMEOUT, self.restart.refresh(step.node_id))
                .await
            {
                Ok(Ok(())) => {}
                _ => {
                    fix_failure(&self.state, step.node_id, "échec du redémarrage du nœud");
                    let _ = tokio::time::timeout(
                        NODE_TIMEOUT,
                        self.restart.restore(step.node_id),
                    )
                    .await;
                    restore_started(&self.restart, &self.state).await;
                    return Err(ClusterError::NodeNotReturned { id: step.node_id });
                }
            }
            if let Ok(mut state) = self.state.lock() {
                state.modified.push(step.node_id);
            }
            if !wait_sync(&self.node, step.node_id, NODE_TIMEOUT).await {
                fix_failure(
                    &self.state,
                    step.node_id,
                    "le nœud redémarré n'est pas revenu synchronisé",
                );
                restore_started(&self.restart, &self.state).await;
                return Err(ClusterError::NodeNotReturned { id: step.node_id });
            }
        }
        if let Err(error) = self.node.activate_version(self.plan.target_version.0).await {
            fix_failure(
                &self.state,
                self.plan.steps.last().map_or(0, |step| step.node_id),
                "échec de l'activation du protocole",
            );
            return Err(error);
        }
        if let Ok(mut state) = self.state.lock() {
            state.state = UpdateState::ActiveProtocol;
        }
        Ok(())
    }
    /// Returns the state of the current step.
    pub fn state(&self) -> UpdateState {
        self.state
            .lock()
            .map(|e| e.state.clone())
            .unwrap_or(UpdateState::Failure {
                node: 0,
                reason: "état indisponible".to_owned(),
            })
    }
    /// Cancels before activation and restores the node already modified.
    pub async fn cancel(&self) -> Result<(), ClusterError> {
        let (modified, active) = self
            .state
            .lock()
            .map(|e| (e.modified.clone(), e.state == UpdateState::ActiveProtocol))
            .map_err(|_| ClusterError::QuorumLost)?;
        if active {
            return Err(ClusterError::AlreadyActivated);
        }
        for id in modified.into_iter().rev() {
            if tokio::time::timeout(Duration::from_secs(60), self.restart.restore(id))
                .await
                .map_or(true, |r| r.is_err())
            {
                fix_failure(&self.state, id, "échec de restauration du nœud");
                return Err(ClusterError::NodeNotReturned { id });
            }
        }
        if let Ok(mut state) = self.state.lock() {
            state.state = UpdateState::WasCancelled;
        }
        Ok(())
    }
}

async fn wait_sync(node: &ClusterNode, id: u64, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, async {
        loop {
            if node
                .status()
                .members
                .iter()
                .any(|m| m.id == id && m.reachable && m.log_state == LogState::ToSynced)
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false)
}

fn fix_failure(state: &Mutex<OrchestrationState>, node: u64, reason: &str) {
    if let Ok(mut state) = state.lock() {
        state.state = UpdateState::Failure {
            node,
            reason: reason.to_owned(),
        };
    }
}

async fn restore_started(
    restart: &Arc<dyn NodeRestart>,
    state: &Mutex<OrchestrationState>,
) {
    let ids = state.lock().map(|e| e.modified.clone()).unwrap_or_default();
    for id in ids.into_iter().rev() {
        let _ = tokio::time::timeout(Duration::from_secs(60), restart.restore(id)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::{
        engine::{Store, CommitNumber},
        replication::network::NodeCertificates,
        replication::{ConfigCluster, RaftTimeouts, LogState, PairConfigure, NodeStatus},
    };
    use std::error::Error;

    #[derive(Default)]
    struct RestartTest {
        calls: Mutex<Vec<(u64, bool)>>,
        update_failure: Option<u64>,
        restoration_failure: Option<u64>,
    }

    impl NodeRestart for RestartTest {
        fn refresh(
            &self,
            node_id: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
            Box::pin(async move {
                self.calls
                    .lock()
                    .map_err(|_| "journal verrouillé".to_owned())?
                    .push((node_id, true));
                if self.update_failure == Some(node_id) {
                    Err("échec simulé".to_owned())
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
                    .push((node_id, false));
                if self.restoration_failure == Some(node_id) {
                    Err("échec simulé".to_owned())
                } else {
                    Ok(())
                }
            })
        }
    }

    async fn real_cluster() -> Result<Vec<Arc<ClusterNode>>, Box<dyn Error>> {
        real_cluster_of(3).await
    }

    async fn real_cluster_of(size: usize) -> Result<Vec<Arc<ClusterNode>>, Box<dyn Error>> {
        let mut addresses = Vec::new();
        for _ in 0..size {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            addresses.push(listener.local_addr()?.to_string());
        }
        let pairs = addresses
            .iter()
            .enumerate()
            .map(|(index, address)| PairConfigure {
                id: index as u64 + 1,
                address: address.clone(),
                name: format!("maj-unitaire-{}", index + 1),
            })
            .collect::<Vec<_>>();
        let key = rcgen::KeyPair::generate()?;
        let certificate = rcgen::CertificateParams::new(Vec::<String>::new())?.self_signed(&key)?;
        let pem = certificate.pem();
        let certificates = NodeCertificates::from_pem(
            pem.as_bytes(),
            pem.as_bytes(),
            key.serialize_pem().as_bytes(),
        )?;
        let mut nodes = Vec::new();
        for (index, address) in addresses.iter().enumerate() {
            let config = crate::cluster::ConfigNode {
                cluster: ConfigCluster {
                    cluster_name: format!("grappe-maj-unitaire-{address}"),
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
            let node = ClusterNode::start(
                config,
                Arc::new(Store::in_memory()?),
                Arc::new(TestLeaderTasks),
                Arc::new(AlarmsTest),
            )
            .await?;
            nodes.push(Arc::new(node));
        }
        Ok(nodes)
    }

    struct TestLeaderTasks;

    impl crate::cluster::LeaderTasks for TestLeaderTasks {
        fn conclude_intentions(
            &self,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            crate::cluster::ResumptionReport,
                            crate::cluster::TaskErrorCategory,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async { Ok(crate::cluster::ResumptionReport::default()) })
        }

        fn start(
            &self,
            _term: u64,
        ) -> Pin<
            Box<dyn Future<Output = Result<(), crate::cluster::TaskErrorCategory>> + Send + '_>,
        > {
            Box::pin(async { Ok(()) })
        }

        fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async {})
        }
    }

    struct AlarmsTest;

    impl crate::cluster::ClusterAlarmSignal for AlarmsTest {
        fn raise(&self, _alarm_type: &'static str, _node: Option<u64>, _text: &str) {}

        fn erase(&self, _alarm_type: &'static str, _node: Option<u64>) {}
    }

    fn status() -> ClusterStatus {
        ClusterStatus {
            node_id: 9,
            role: Role::Leader,
            leader: Some(PairConfigure {
                id: 9,
                address: "127.0.0.1:9".into(),
                name: "n9".into(),
            }),
            term: 1,
            members: vec![
                NodeStatus {
                    id: 9,
                    address: "127.0.0.1:9".into(),
                    role: Role::Leader,
                    log_state: LogState::ToSynced,
                    delay: 0,
                    reachable: true,
                },
                NodeStatus {
                    id: 4,
                    address: "127.0.0.1:4".into(),
                    role: Role::Follower,
                    log_state: LogState::ToSynced,
                    delay: 0,
                    reachable: true,
                },
                NodeStatus {
                    id: 2,
                    address: "127.0.0.1:2".into(),
                    role: Role::Follower,
                    log_state: LogState::ToSynced,
                    delay: 0,
                    reachable: true,
                },
            ],
            connected: vec![2, 4, 9],
            last_applied: CommitNumber(0),
            active_protocol: 1,
            read_only: false,
        }
    }

    // exigence: NSO-HA-MAJ-01
    #[test]
    fn plan_sorts_followers_and_keeps_leader_last() {
        let plan = UpdatePlan::compute(&status(), ProtocolVersion(2));
        assert_eq!(
            plan.map(|p| p.steps.iter().map(|e| e.node_id).collect::<Vec<_>>())
                .unwrap_or_default(),
            vec![2, 4, 9]
        );
    }

    // exigence: NSO-HA-MAJ-01
    #[test]
    fn plan_rejects_unreachable_peer() {
        let mut status = status();
        status.members[0].reachable = false;
        assert!(matches!(
            UpdatePlan::compute(&status, ProtocolVersion(2)),
            Err(ClusterError::IncompleteCluster { .. })
        ));
    }

    // exigence: NSO-HA-MAJ-01
    #[tokio::test(flavor = "multi_thread")]
    async fn orchestration_update_all_members_before_activation()
    -> Result<(), Box<dyn Error>> {
        let nodes = real_cluster().await?;
        let leader = Arc::clone(&nodes[0]);
        let plan = UpdatePlan::compute(&leader.status(), ProtocolVersion(1))?;
        let restart = Arc::new(RestartTest::default());
        let orchestration = UpdateOrchestration::new_value(leader, plan, restart.clone());

        orchestration.launch().await?;

        assert_eq!(orchestration.state(), UpdateState::ActiveProtocol);
        assert_eq!(
            restart
                .calls
                .lock()
                .map_err(|error| error.to_string())?
                .iter()
                .filter(|(_, update)| *update)
                .count(),
            3
        );
        Ok(())
    }

    // exigence: NSO-HA-MAJ-01
    #[tokio::test(flavor = "multi_thread")]
    async fn orchestration_restores_modified_nodes_after_activation_failure()
    -> Result<(), Box<dyn Error>> {
        let nodes = real_cluster().await?;
        let leader = Arc::clone(&nodes[0]);
        let plan = UpdatePlan::compute(&leader.status(), ProtocolVersion(2))?;
        let restart = Arc::new(RestartTest::default());
        let orchestration = UpdateOrchestration::new_value(leader, plan, restart.clone());

        assert!(matches!(
            orchestration.launch().await,
            Err(ClusterError::Storage(_))
        ));
        assert!(matches!(orchestration.state(), UpdateState::Failure { .. }));
        orchestration.cancel().await?;
        assert_eq!(orchestration.state(), UpdateState::WasCancelled);
        assert_eq!(
            restart
                .calls
                .lock()
                .map_err(|error| error.to_string())?
                .iter()
                .filter(|(_, update)| !*update)
                .count(),
            3
        );
        Ok(())
    }

    // exigence: NSO-HA-MAJ-01
    #[tokio::test(flavor = "multi_thread")]
    async fn orchestration_restores_modified_members_after_restart_failure()
    -> Result<(), Box<dyn Error>> {
        let nodes = real_cluster().await?;
        let leader = Arc::clone(&nodes[0]);
        let plan = UpdatePlan::compute(&leader.status(), ProtocolVersion(1))?;
        let restart = Arc::new(RestartTest {
            calls: Mutex::new(Vec::new()),
            update_failure: Some(plan.steps[1].node_id),
            restoration_failure: None,
        });
        let orchestration =
            UpdateOrchestration::new_value(leader, plan.clone(), restart.clone());

        assert!(matches!(
            orchestration.launch().await,
            Err(ClusterError::NodeNotReturned { .. })
        ));
        assert!(matches!(orchestration.state(), UpdateState::Failure { .. }));
        orchestration.cancel().await?;
        assert_eq!(orchestration.state(), UpdateState::WasCancelled);
        let calls = restart
            .calls
            .lock()
            .map_err(|error| error.to_string())?;
        let restorations = calls
            .iter()
            .filter(|(_, update)| !*update)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        assert_eq!(
            restorations,
            vec![
                plan.steps[1].node_id,
                plan.steps[0].node_id,
                plan.steps[0].node_id
            ]
        );
        Ok(())
    }

    // exigence: NSO-HA-MAJ-01
    #[tokio::test(flavor = "multi_thread")]
    async fn orchestration_cluster_maximum_active_after_five_nodes() -> Result<(), Box<dyn Error>>
    {
        let nodes = real_cluster_of(5).await?;
        let leader = Arc::clone(&nodes[0]);
        let plan = UpdatePlan::compute(&leader.status(), ProtocolVersion(1))?;
        let orchestration =
            UpdateOrchestration::new_value(leader, plan, Arc::new(RestartTest::default()));
        let start = std::time::Instant::now();

        orchestration.launch().await?;

        let duration = start.elapsed();
        eprintln!("mesure WP815, mise à jour de cinq nœuds: {duration:?}");
        assert_eq!(orchestration.state(), UpdateState::ActiveProtocol);
        Ok(())
    }
}
