//! Lifecycle of the server node that is a member of a Raft cluster.

use std::{
    collections::HashSet,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use nos_store::{
    engine::{CommitNumber, Store},
    errors::StorageError,
    replication::{Cluster, ClusterEvent, ClusterStatus, ConfigCluster, Role},
};

/// Cluster configuration and maximum protocol version announced locally.
#[derive(Debug, Clone)]
pub struct ConfigNode {
    /// Parameters of the local Raft node.
    pub cluster: ConfigCluster,
    /// Maximum version announced by this binary.
    pub max_protocol: u16,
    /// Creates a new cluster at startup if true.
    pub create: bool,
}

/// Summary of the resumption of transaction intents after election.
#[derive(Debug, Clone, Default)]
pub struct ResumptionReport {
    /// Number of unfinished transactions brought back to the reference copy.
    pub transactions_resumed: u32,
    /// Number of queue items checked during resumption.
    pub elements_queue_verified: u32,
}

/// Safe categories returned by leader tasks; no free text is propagated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskErrorCategory {
    /// Resuming an intent failed.
    Resumption,
    /// The queue check failed.
    File,
    /// Starting the tasks failed.
    Startup,
}

/// Application tasks that follow the leader state.
pub trait LeaderTasks: Send + Sync {
    /// Ends the intents left by the former leader without blind resend.
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>;
    /// Starts the tasks reserved for the leader for the given term.
    fn start(
        &self,
        term: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskErrorCategory>> + Send + '_>>;
    /// Stops the tasks reserved for the leader.
    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Interface for raising and clearing cluster alarms.
pub trait ClusterAlarmSignal: Send + Sync {
    /// Raises an alarm with its type, the optional member and a text without secrets.
    fn raise(&self, alarm_type: &'static str, node: Option<u64>, text: &str);
    /// Clears the alarm of this type for the optional member.
    fn erase(&self, alarm_type: &'static str, node: Option<u64>);
}

/// Alarm identity when the node is lost.
pub const NODE_ALARM_LOST: &str = "nos-grappe-noeud-perdu";
/// Alarm identity when the majority is lost.
pub const QUORUM_ALARM_LOST: &str = "nos-grappe-quorum-perdu";
/// Alarm identity when the log of a member is lagging.
pub const NODE_ALARM_LATE: &str = "nos-grappe-noeud-en-retard";
/// Alarm identity when the admission of a member is refused.
pub const NODE_ALARM_REFUSED: &str = "nos-grappe-noeud-refuse";

/// Error exposed by the server cluster management.
#[derive(Debug)]
pub enum ClusterError {
    /// The local node is not the leader; the known address is given if possible.
    LeaderStep {
        /// Address of the leader known locally.
        known_leader: Option<String>,
    },
    /// The majority of members is not available.
    QuorumLost,
    /// One or more members are unreachable during an update.
    IncompleteCluster {
        /// Identifiers of the unreachable members.
        unreachable: Vec<u64>,
    },
    /// The restarted member did not come back synchronized within the expected delay.
    NodeNotReturned {
        /// Identifier of the member that did not come back.
        id: u64,
    },
    /// An orchestration was cancelled before activation of the target protocol.
    WasCancelled,
    /// The activation is already confirmed and can no longer be cancelled.
    AlreadyActivated,
    /// An application task for the leader transition failed.
    Tasks(TaskErrorCategory),
    /// A store or Raft operation failed.
    Storage(StorageError),
}

impl fmt::Display for ClusterError {
    /// Formats the error with its context useful to the operator.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LeaderStep { known_leader } => write!(
                f,
                "this node is not the leader (known leader: {known_leader:?})"
            ),
            Self::QuorumLost => f.write_str("cluster quorum lost"),
            Self::IncompleteCluster { unreachable } => write!(
                f,
                "incomplete cluster, unreachable members: {unreachable:?}"
            ),
            Self::NodeNotReturned { id } => write!(f, "node {id} did not come back synchronized"),
            Self::WasCancelled => f.write_str("update cancelled"),
            Self::AlreadyActivated => f.write_str("the protocol version is already activated"),
            Self::Tasks(_) => f.write_str("leader tasks failed (detail removed)"),
            Self::Storage(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ClusterError {}

impl From<StorageError> for ClusterError {
    /// Wraps a store error without losing its typed variant.
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

/// Opaque token associated with the current leader term.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderToken {
    /// Raft term at the time the token was issued.
    pub term: u64,
}

/// Local server that links the application tasks to the Raft cluster.
struct NodeState {
    cluster: Mutex<Option<Arc<Cluster>>>,
    store: Arc<Store>,
    tasks: Arc<dyn LeaderTasks>,
    alarms: Arc<dyn ClusterAlarmSignal>,
    timeout: Duration,
    active_alarms: Mutex<HashSet<(&'static str, Option<u64>)>>,
    stopped: std::sync::atomic::AtomicBool,
    active_leader: std::sync::atomic::AtomicBool,
    transition: tokio::sync::Mutex<()>,
}

/// Local server that links the application tasks to the Raft cluster.
pub struct ClusterNode {
    state: Arc<NodeState>,
    watcher: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl fmt::Debug for ClusterNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoeudGrappe")
            .field("statut", &self.status())
            .finish_non_exhaustive()
    }
}

impl ClusterNode {
    /// Starts the node, wires the writes to Raft and handles role changes.
    pub async fn start(
        mut config: ConfigNode,
        store: Arc<Store>,
        tasks: Arc<dyn LeaderTasks>,
        alarms: Arc<dyn ClusterAlarmSignal>,
    ) -> Result<Self, ClusterError> {
        let timeout = config.cluster.timeouts.network_timeout;
        // The store API described in `pairs` the other voters. Some
        // callers provide the full list, local node included.
        config.cluster.pairs.retain(|pair| {
            pair.id != config.cluster.node_id && pair.address != config.cluster.address
        });
        let engine = if config.create {
            match tokio::time::timeout(
                timeout,
                Cluster::create(config.cluster.clone(), Arc::clone(&store)),
            )
            .await
            .map_err(|_| ClusterError::QuorumLost)?
            {
                Ok(cluster) => cluster,
                Err(StorageError::ExistingCluster) => tokio::time::timeout(
                    timeout,
                    Cluster::start(config.cluster, Arc::clone(&store)),
                )
                .await
                .map_err(|_| ClusterError::QuorumLost)??,
                Err(error) => return Err(error.into()),
            }
        } else {
            tokio::time::timeout(timeout, Cluster::start(config.cluster, Arc::clone(&store)))
                .await
                .map_err(|_| ClusterError::QuorumLost)??
        };
        let state = Arc::new(NodeState {
            cluster: Mutex::new(Some(Arc::new(engine))),
            store,
            tasks,
            alarms,
            timeout,
            active_alarms: Mutex::new(HashSet::new()),
            stopped: std::sync::atomic::AtomicBool::new(false),
            active_leader: std::sync::atomic::AtomicBool::new(false),
            transition: tokio::sync::Mutex::new(()),
        });
        let mut receiver = {
            let guard = state.cluster.lock().map_err(|_| ClusterError::QuorumLost)?;
            guard.as_ref().ok_or(ClusterError::QuorumLost)?.subscribe()
        };
        let task_state = Arc::clone(&state);
        let watcher = tokio::spawn(async move {
            loop {
                match receiver.recv().await {
                    Ok(ClusterEvent::BecomesLeader { term }) => {
                        transition_leader(&task_state, term).await;
                    }
                    Ok(ClusterEvent::BecomesFollower { leader, .. }) => {
                        transition_follower(
                            &task_state,
                            leader.as_ref().map(|p| p.address.as_str()),
                        )
                        .await;
                    }
                    Ok(ClusterEvent::QuorumLost) => alarm(
                        &task_state,
                        QUORUM_ALARM_LOST,
                        None,
                        true,
                        "the cluster majority is lost",
                    ),
                    Ok(ClusterEvent::QuorumFound) => {
                        alarm(&task_state, QUORUM_ALARM_LOST, None, false, "")
                    }
                    Ok(ClusterEvent::NodeLost { id }) => alarm(
                        &task_state,
                        NODE_ALARM_LOST,
                        Some(id),
                        true,
                        "a cluster member no longer responds",
                    ),
                    Ok(ClusterEvent::NodeFound { id }) => {
                        alarm(&task_state, NODE_ALARM_LOST, Some(id), false, "")
                    }
                    Ok(ClusterEvent::ChangedMembers) => update_alarm_delay(&task_state),
                    Ok(ClusterEvent::NodeDeactivated { .. }) => alarm(
                        &task_state,
                        NODE_ALARM_REFUSED,
                        None,
                        true,
                        "this node is deactivated by the cluster",
                    ),
                    Ok(ClusterEvent::ActiveProtocol(_) | ClusterEvent::ReadOnly(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        update_alarm_delay(&task_state)
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
                if task_state
                    .stopped
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    break;
                }
            }
        });
        let node = Self {
            state,
            watcher: Mutex::new(Some(watcher)),
        };
        let status = node.status();
        if status.role == Role::Leader {
            transition_leader(&node.state, status.term).await;
        }
        Ok(node)
    }
    /// Returns a token only if the node is leader and holds the quorum.
    pub fn token(&self) -> Result<LeaderToken, ClusterError> {
        let status = self.status();
        if status.role != Role::Leader {
            return Err(ClusterError::LeaderStep {
                known_leader: status.leader.map(|m| m.address),
            });
        }
        if status.connected.len() <= status.members.len() / 2 {
            return Err(ClusterError::QuorumLost);
        }
        Ok(LeaderToken { term: status.term })
    }
    /// Refuses a write on a follower before any application work.
    pub fn refuse_if_follower(&self) -> Result<(), ClusterError> {
        self.token().map(|_| ())
    }
    /// Returns the status of the members and of the local log.
    pub fn status(&self) -> ClusterStatus {
        match self.state.cluster.lock() {
            Ok(guard) => guard
                .as_ref()
                .map(|cluster| cluster.status())
                .unwrap_or_else(|| ClusterStatus {
                    node_id: 0,
                    role: Role::Deactivated,
                    leader: None,
                    term: 0,
                    members: Vec::new(),
                    connected: Vec::new(),
                    last_applied: CommitNumber(0),
                    active_protocol: 0,
                    read_only: true,
                }),
            Err(_) => ClusterStatus {
                node_id: 0,
                role: Role::Deactivated,
                leader: None,
                term: 0,
                members: Vec::new(),
                connected: Vec::new(),
                last_applied: CommitNumber(0),
                active_protocol: 0,
                read_only: true,
            },
        }
    }
    pub(crate) async fn activate_version(&self, version: u16) -> Result<(), ClusterError> {
        let engine = {
            let guard = self
                .state
                .cluster
                .lock()
                .map_err(|_| ClusterError::QuorumLost)?;
            Arc::clone(guard.as_ref().ok_or(ClusterError::QuorumLost)?)
        };
        tokio::time::timeout(self.state.timeout, async move {
            engine.activate_protocol_version(version).await
        })
        .await
        .map_err(|_| ClusterError::QuorumLost)??;
        Ok(())
    }
    /// Waits for a read confirmed by the quorum and returns the current commit number.
    pub async fn reading_up_to_date(&self) -> Result<CommitNumber, ClusterError> {
        let engine = {
            let guard = self
                .state
                .cluster
                .lock()
                .map_err(|_| ClusterError::QuorumLost)?;
            Arc::clone(guard.as_ref().ok_or(ClusterError::QuorumLost)?)
        };
        tokio::time::timeout(
            self.state.timeout,
            async move { engine.reading_linear().await },
        )
        .await
        .map_err(|_| ClusterError::QuorumLost)?
        .map_err(Into::into)
    }
    /// Stops the watcher, leader tasks, and Raft engine without requiring unique ownership of `self`.
    pub async fn stop_shared(&self) -> Result<(), ClusterError> {
        self.state
            .stopped
            .store(true, std::sync::atomic::Ordering::Release);
        let watcher = self
            .watcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = watcher {
            task.abort();
            let _ = task.await;
        }
        transition_follower(&self.state, None).await;
        self.state.store.disconnect_replication();
        let engine = self
            .state
            .cluster
            .lock()
            .map_err(|_| ClusterError::QuorumLost)?
            .take();
        if let Some(engine) = engine {
            let engine = Arc::try_unwrap(engine).map_err(|_| ClusterError::QuorumLost)?;
            tokio::time::timeout(self.state.timeout, engine.stop())
                .await
                .map_err(|_| ClusterError::QuorumLost)??;
        }
        Ok(())
    }

    /// Stops the leader tasks then the Raft engine.
    pub async fn stop(self) -> Result<(), ClusterError> {
        self.stop_shared().await
    }
}

async fn transition_leader(state: &Arc<NodeState>, term: u64) {
    let _transition = state.transition.lock().await;
    if state.stopped.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }
    if state
        .active_leader
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    if tokio::time::timeout(state.timeout, state.tasks.conclude_intentions())
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        state
            .active_leader
            .store(false, std::sync::atomic::Ordering::Release);
        alarm(
            state,
            NODE_ALARM_REFUSED,
            None,
            true,
            "resuming the intentions failed",
        );
        return;
    }
    if tokio::time::timeout(state.timeout, state.tasks.start(term))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        state
            .active_leader
            .store(false, std::sync::atomic::Ordering::Release);
        let _ = tokio::time::timeout(state.timeout, state.tasks.stop()).await;
        alarm(
            state,
            NODE_ALARM_REFUSED,
            None,
            true,
            "starting the leader tasks failed",
        );
        let cluster = state
            .cluster
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone));
        if let Some(cluster) = cluster {
            let _ =
                tokio::time::timeout(
                    state.timeout,
                    async move { cluster.transfer_leader(None).await },
                )
                .await;
        }
    } else {
        alarm(state, NODE_ALARM_REFUSED, None, false, "");
    }
}

async fn transition_follower(state: &Arc<NodeState>, _leader: Option<&str>) {
    let _transition = state.transition.lock().await;
    state
        .active_leader
        .store(false, std::sync::atomic::Ordering::Release);
    state.tasks.stop().await;
}

fn alarm(state: &NodeState, name: &'static str, node: Option<u64>, active: bool, text: &str) {
    if let Ok(mut active_set) = state.active_alarms.lock() {
        if active {
            if active_set.insert((name, node)) {
                state.alarms.raise(name, node, text);
            }
        } else if active_set.remove(&(name, node)) {
            state.alarms.erase(name, node);
        }
    }
}

fn update_alarm_delay(state: &NodeState) {
    if let Ok(guard) = state.cluster.lock()
        && let Some(cluster) = guard.as_ref()
    {
        for member in cluster.status().members {
            alarm(
                state,
                NODE_ALARM_LATE,
                Some(member.id),
                member.log_state != nos_store::replication::LogState::ToSynced,
                "the member's log is lagging",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: NSO-HA-REPLICATION-02
    #[test]
    fn follower_denial_indicates_typed_error() {
        let error = ClusterError::LeaderStep {
            known_leader: Some("127.0.0.1:9000".to_owned()),
        };
        assert!(error.to_string().contains("127.0.0.1:9000"));
        assert!(matches!(error, ClusterError::LeaderStep { .. }));
    }

    #[test]
    fn cluster_errors_keep_their_specific_operator_messages() {
        let cases = [
            (ClusterError::QuorumLost, "cluster quorum lost"),
            (
                ClusterError::IncompleteCluster {
                    unreachable: vec![3, 8],
                },
                "incomplete cluster, unreachable members: [3, 8]",
            ),
            (
                ClusterError::NodeNotReturned { id: 8 },
                "node 8 did not come back synchronized",
            ),
            (ClusterError::WasCancelled, "update cancelled"),
            (
                ClusterError::AlreadyActivated,
                "the protocol version is already activated",
            ),
            (
                ClusterError::Tasks(TaskErrorCategory::Startup),
                "leader tasks failed (detail removed)",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }

        let storage = StorageError::Io {
            path: "state.db".into(),
            message: "read failed".to_owned(),
        };
        let error = ClusterError::from(storage);
        assert_eq!(error.to_string(), "I/O error on state.db: read failed");
        assert!(matches!(error, ClusterError::Storage(_)));
    }
}
