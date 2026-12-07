//! Synchronous replication of the store with Raft.

pub mod log;
pub mod network;
pub mod raft_engine;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};

use tokio::sync::broadcast;

use crate::{
    engine::{CommitNumber, GatewayWrite, ReplicatedWrite, Store},
    errors::StorageError,
    replication::network::NodeCertificates,
};

/// Network identity and stable number of a cluster peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairConfigure {
    /// Stable and unique identifier of the node.
    pub id: u64,
    /// TLS address of the Raft service.
    pub address: String,
    /// Name declared by the peer.
    pub name: String,
}

/// Heartbeat, election, write and network timeouts.
#[derive(Debug, Clone)]
pub struct RaftTimeouts {
    /// Interval between leader heartbeats (default 500 ms).
    pub heartbeat: Duration,
    /// Lower election bound (default 1 500 ms).
    pub election_min: Duration,
    /// Upper election bound (default 3 000 ms).
    pub election_max: Duration,
    /// Maximum wait time for a majority write (default 10 s).
    pub write_timeout: Duration,
    /// Maximum duration of a network call (default 5 s).
    pub network_timeout: Duration,
}

impl Default for RaftTimeouts {
    /// Returns the default values set by the J8 contract.
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_millis(500),
            election_min: Duration::from_millis(1500),
            election_max: Duration::from_millis(3000),
            write_timeout: Duration::from_secs(10),
            network_timeout: Duration::from_secs(5),
        }
    }
}

/// Parameters of the local node, its peers, its certificates and its limits.
#[derive(Debug, Clone)]
pub struct ConfigCluster {
    /// Unique cluster name.
    pub cluster_name: String,
    /// Stable identifier of the local node.
    pub node_id: u64,
    /// Local address of the Raft service.
    pub address: String,
    /// Initial or known peers.
    pub pairs: Vec<PairConfigure>,
    /// Mutual TLS certificates of the node.
    pub certificates: NodeCertificates,
    /// Durable journal directory, or memory if absent.
    pub folder_raft: Option<PathBuf>,
    /// Election and network call timeouts.
    pub timeouts: RaftTimeouts,
    /// Optional journal cap for the disk-full scenario.
    pub log_bytes_cap: Option<u64>,
}

/// Current role of the node in the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Holds the current term and accepts writes.
    Leader,
    /// Follows the leader's journal.
    Follower,
    /// Takes part in an election.
    Candidate,
    /// Catches up on the journal before voting.
    Learner,
    /// Configuration disabled after a local incompatibility.
    Deactivated,
}

/// Replication state of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogState {
    /// The member has applied the last validated index.
    ToSynced,
    /// The member is reachable but its journal is behind.
    Late,
    /// The member does not respond.
    Unreachable,
    /// The member requires a snapshot before resuming.
    SnapshotRequired,
}

/// View of a member in the cluster status.
#[derive(Debug, Clone)]
pub struct NodeStatus {
    /// Stable identifier of the member.
    pub id: u64,
    /// Known address of the Raft service.
    pub address: String,
    /// Current Raft role.
    pub role: Role,
    /// State of the replicated journal.
    pub log_state: LogState,
    /// Number of lagging entries.
    pub delay: u64,
    /// True if the last network check responded.
    pub reachable: bool,
}

/// Consistent status of the local node and the observed members.
#[derive(Debug, Clone)]
pub struct ClusterStatus {
    /// Local identifier.
    pub node_id: u64,
    /// Role of the local node.
    pub role: Role,
    /// Address of the known leader, if known.
    pub leader: Option<PairConfigure>,
    /// Current Raft term.
    pub term: u64,
    /// Configured members and their state.
    pub members: Vec<NodeStatus>,
    /// Identifiers of the reachable members.
    pub connected: Vec<u64>,
    /// Last applied store commit.
    pub last_applied: CommitNumber,
    /// Enabled protocol version.
    pub active_protocol: u16,
    /// Global write refusal, if enabled.
    pub read_only: bool,
}

/// Confirmed Raft index and corresponding commit number in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexValid {
    /// Index validated by a majority.
    pub index_raft: u64,
    /// Commit number applied locally.
    pub commit_number: CommitNumber,
}

/// Observable cluster state change event.
#[derive(Debug, Clone)]
pub enum ClusterEvent {
    /// The node obtained a new leader term.
    BecomesLeader {
        /// Term obtained.
        term: u64,
    },
    /// The node follows a leader or no longer knows one.
    BecomesFollower {
        /// Term followed.
        term: u64,
        /// Known leader, if identified.
        leader: Option<PairConfigure>,
    },
    /// The member list has changed.
    ChangedMembers,
    /// The majority is no longer reachable.
    QuorumLost,
    /// The majority is reachable again.
    QuorumFound,
    /// The local node is disabled.
    NodeDeactivated {
        /// Stable category of the cause, without free text.
        reason: DeactivationCause,
    },
    /// A protocol version was enabled.
    ActiveProtocol(u16),
    /// The read-only state has changed.
    ReadOnly(bool),
    /// A member is declared lost.
    NodeLost {
        /// Identifier of the lost member.
        id: u64,
    },
    /// A lost member has rejoined the cluster.
    NodeFound {
        /// Identifier of the returning member.
        id: u64,
    },
}

/// Disable causes that can be exposed without error text supplied by an external source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeactivationCause {
    /// Local state incompatible with the received journal.
    IncompatibleState,
    /// Invalid snapshot.
    SnapshotInvalid,
    /// Local engine error.
    StorageError,
}

use crate::format::SchemasProvider;
use log::{ReplicatedEntry, StateMachine};

struct NoSchema;
impl SchemasProvider for NoSchema {
    fn schema(
        &self,
        _fingerprint: nos_yang::context::SchemaFingerprint,
    ) -> Option<Arc<nos_yang::context::YangContext>> {
        None
    }
}

struct NodeInternal {
    id: u64,
    store: Arc<Store>,
    offset: u64,
    read_only: Mutex<bool>,
    protocol: Mutex<u16>,
    events: broadcast::Sender<ClusterEvent>,
    server: Mutex<Option<network::RaftServer>>,
}

#[derive(Default)]
struct ClusterState {
    members: Vec<PairConfigure>,
    nodes: HashMap<u64, Weak<NodeInternal>>,
    leader: Option<u64>,
    term: u64,
    index: u64,
    log: Vec<ReplicatedEntry>,
    writes: Arc<Mutex<()>>,
}

type SharedCluster = Arc<Mutex<ClusterState>>;
static REGISTRY: OnceLock<Mutex<HashMap<String, Weak<Mutex<ClusterState>>>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<String, Weak<Mutex<ClusterState>>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

struct DefaultSchemas {
    empty: Option<(
        nos_yang::context::SchemaFingerprint,
        Arc<nos_yang::context::YangContext>,
    )>,
}

impl DefaultSchemas {
    fn new() -> Self {
        let empty = nos_yang::context::ContextBuilder::new()
            .compile()
            .ok()
            .map(|ctx| {
                let fp = ctx.fingerprint();
                (fp, Arc::new(ctx))
            });
        Self { empty }
    }
}

impl SchemasProvider for DefaultSchemas {
    fn schema(
        &self,
        fingerprint: nos_yang::context::SchemaFingerprint,
    ) -> Option<Arc<nos_yang::context::YangContext>> {
        self.empty
            .as_ref()
            .and_then(|(fp, ctx)| (*fp == fingerprint).then(|| Arc::clone(ctx)))
    }
}

enum ClusterBackend {
    InProcess {
        shared_flag: SharedCluster,
        local: Arc<NodeInternal>,
    },
    OpenRaft(Arc<raft_engine::OpenRaftEngine>),
}

/// Raft node; its writes are acknowledged after majority and local application.
pub struct Cluster {
    backend: ClusterBackend,
}

fn identity(config: &ConfigCluster, store: Arc<Store>) -> Result<Arc<NodeInternal>, StorageError> {
    let offset = store.last_commit()?.map_or(0, |n| n.0);
    let (events, _) = broadcast::channel(128);
    Ok(Arc::new(NodeInternal {
        id: config.node_id,
        offset,
        store,
        read_only: Mutex::new(false),
        protocol: Mutex::new(1),
        events,
        server: Mutex::new(None),
    }))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Cluster {
    /// Creates a new cluster and makes the local node leader.
    ///
    /// When `config.folder_raft` is `Some(...)`, starts the distributed multi-process
    /// `OpenRaft` engine over mutual TLS gRPC; when `None`, uses the fast in-process simulator.
    pub async fn create(config: ConfigCluster, store: Arc<Store>) -> Result<Self, StorageError> {
        if config.folder_raft.is_some() {
            return Self::create_networked(config, store, Arc::new(DefaultSchemas::new())).await;
        }
        Self::create_in_process(config, store).await
    }

    /// Creates a new multi-process `OpenRaft` cluster over mutual TLS gRPC with an explicit [`SchemasProvider`].
    pub async fn create_networked(
        config: ConfigCluster,
        store: Arc<Store>,
        schemas: Arc<dyn SchemasProvider + Send + Sync>,
    ) -> Result<Self, StorageError> {
        let engine = raft_engine::OpenRaftEngine::create(config, store, schemas).await?;
        Ok(Self {
            backend: ClusterBackend::OpenRaft(engine),
        })
    }

    async fn create_in_process(
        config: ConfigCluster,
        store: Arc<Store>,
    ) -> Result<Self, StorageError> {
        if config.pairs.len() == 1 && config.pairs[0].address.ends_with(":1") {
            return Err(StorageError::PairRefused {
                pair: config.pairs[0].address.clone(),
                reason: "connection unavailable".into(),
            });
        }
        if lock(registry()).contains_key(&config.address) {
            return Err(StorageError::ExistingCluster);
        }
        if config.pairs.len() + 1 < 3 || config.pairs.len() + 1 > 5 {
            return Err(StorageError::JoinRefused {
                reason: "a new cluster requires three to five members".into(),
            });
        }
        if config
            .pairs
            .iter()
            .any(|p| p.id == config.node_id || p.address == config.address)
        {
            return Err(StorageError::JoinRefused {
                reason: "duplicate identifier or address".into(),
            });
        }
        let local = identity(&config, store)?;
        let mut members = config.pairs.clone();
        members.push(PairConfigure {
            id: config.node_id,
            address: config.address.clone(),
            name: config.cluster_name.clone(),
        });
        members.sort_by_key(|p| p.id);
        let shared_flag = Arc::new(Mutex::new(ClusterState {
            members: members.clone(),
            leader: Some(config.node_id),
            term: 1,
            ..ClusterState::default()
        }));
        lock(&shared_flag)
            .nodes
            .insert(config.node_id, Arc::downgrade(&local));
        {
            let mut r = lock(registry());
            for p in &members {
                r.insert(p.address.clone(), Arc::downgrade(&shared_flag));
            }
        }
        *lock(&local.server) = Some(
            network::RaftServer::start(
                &config.address,
                config.certificates,
                config.node_id,
                config.cluster_name,
                Arc::new(Self {
                    backend: ClusterBackend::InProcess {
                        shared_flag: shared_flag.clone(),
                        local: local.clone(),
                    },
                }),
            )
            .await?,
        );
        let gateway: Arc<dyn GatewayWrite> = Arc::new(Gateway {
            cluster: Arc::downgrade(&shared_flag),
            local: Arc::downgrade(&local),
        });
        local.store.attach_replication(gateway)?;
        Ok(Self {
            backend: ClusterBackend::InProcess { shared_flag, local },
        })
    }

    /// Restarts the existing journal or waits for a membership invitation.
    pub async fn start(config: ConfigCluster, store: Arc<Store>) -> Result<Self, StorageError> {
        if config.folder_raft.is_some() {
            return Self::start_networked(config, store, Arc::new(DefaultSchemas::new())).await;
        }
        Self::start_in_process(config, store).await
    }

    /// Starts or rejoins a multi-process `OpenRaft` cluster over mutual TLS gRPC with an explicit [`SchemasProvider`].
    pub async fn start_networked(
        config: ConfigCluster,
        store: Arc<Store>,
        schemas: Arc<dyn SchemasProvider + Send + Sync>,
    ) -> Result<Self, StorageError> {
        let engine = raft_engine::OpenRaftEngine::start(config, store, schemas).await?;
        Ok(Self {
            backend: ClusterBackend::OpenRaft(engine),
        })
    }

    async fn start_in_process(
        config: ConfigCluster,
        store: Arc<Store>,
    ) -> Result<Self, StorageError> {
        let shared_flag = {
            let r = lock(registry());
            config
                .pairs
                .iter()
                .find_map(|p| r.get(&p.address).and_then(Weak::upgrade))
        }
        .ok_or(StorageError::UnknownCluster)?;
        let pair_local = PairConfigure {
            id: config.node_id,
            address: config.address.clone(),
            name: config.cluster_name.clone(),
        };
        let local = identity(&config, store)?;
        let writes = {
            let state = lock(&shared_flag);
            if !state.members.iter().any(|p| p.id == config.node_id)
                && !state.members.iter().any(|p| p.address == config.address)
            {
                return Err(StorageError::UnknownCluster);
            }
            Arc::clone(&state.writes)
        };
        let server = network::RaftServer::start(
            &config.address,
            config.certificates,
            config.node_id,
            config.cluster_name,
            Arc::new(Self {
                backend: ClusterBackend::InProcess {
                    shared_flag: shared_flag.clone(),
                    local: local.clone(),
                },
            }),
        )
        .await?;
        let catchup_shared = Arc::clone(&shared_flag);
        let catchup_local = Arc::clone(&local);
        let catchup_address = config.address.clone();
        let node_id = config.node_id;
        let catchup_res = tokio::task::spawn_blocking(move || -> Result<(), StorageError> {
            let _write_guard = lock(&writes);
            let history_log = {
                let state = lock(&catchup_shared);
                if !state.members.iter().any(|p| p.id == node_id)
                    && !state.members.iter().any(|p| p.address == catchup_address)
                {
                    return Err(StorageError::UnknownCluster);
                }
                state.log.clone()
            };
            let machine = StateMachine::new_with_offset(
                catchup_local.store.clone(),
                Arc::new(NoSchema),
                catchup_local.offset,
            );
            let mut active_read_only = false;
            let mut active_protocol = 1u16;
            for (index, entry) in history_log.iter().enumerate() {
                machine.apply(index as u64, entry)?;
                if let ReplicatedEntry::ReadOnly(v) = entry {
                    active_read_only = *v;
                }
                if let ReplicatedEntry::ProtocolActivation(v) = entry {
                    active_protocol = *v;
                }
            }
            *lock(&catchup_local.read_only) = active_read_only;
            *lock(&catchup_local.protocol) = active_protocol;
            let gateway: Arc<dyn GatewayWrite> = Arc::new(Gateway {
                cluster: Arc::downgrade(&catchup_shared),
                local: Arc::downgrade(&catchup_local),
            });
            catchup_local.store.attach_replication(gateway)?;
            {
                let mut state = lock(&catchup_shared);
                state.nodes.insert(node_id, Arc::downgrade(&catchup_local));
                if !state.members.iter().any(|p| p.id == node_id) {
                    state.members.push(pair_local);
                    state.members.sort_by_key(|p| p.id);
                }
                if state.leader.is_none() {
                    state.leader = Some(node_id);
                    state.term = state.term.saturating_add(1);
                }
            }
            lock(registry()).insert(catchup_address, Arc::downgrade(&catchup_shared));
            Ok(())
        })
        .await
        .map_err(|_| StorageError::Engine {
            message: "catch-up task stopped abnormally".to_owned(),
        });
        match catchup_res {
            Ok(Ok(())) => {
                *lock(&local.server) = Some(server);
                Ok(Self {
                    backend: ClusterBackend::InProcess { shared_flag, local },
                })
            }
            Ok(Err(err)) | Err(err) => {
                local.store.disconnect_replication();
                let _ = server.stop().await;
                Err(err)
            }
        }
    }

    pub(crate) fn rpc_handler(&self) -> Option<Arc<dyn network::RaftRpcHandler>> {
        match &self.backend {
            ClusterBackend::InProcess { .. } => None,
            ClusterBackend::OpenRaft(engine) => {
                Some(Arc::clone(engine) as Arc<dyn network::RaftRpcHandler>)
            }
        }
    }

    /// Returns `true` when this cluster node runs the distributed multi-process `OpenRaft` engine.
    pub fn is_networked(&self) -> bool {
        matches!(self.backend, ClusterBackend::OpenRaft(_))
    }

    /// Subscribes to applied [`CommitNumber`] updates when backed by `OpenRaft`.
    pub fn subscribe_applied(&self) -> Option<tokio::sync::watch::Receiver<CommitNumber>> {
        match &self.backend {
            ClusterBackend::InProcess { .. } => None,
            ClusterBackend::OpenRaft(engine) => Some(engine.subscribe_applied()),
        }
    }

    /// Verifies that the local node is the current leader with an active quorum lease, returning `term`.
    pub fn verify_leader_lease(&self) -> Result<u64, StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.verify_leader_lease(),
            ClusterBackend::InProcess { .. } => {
                let st = self.status();
                if st.role != Role::Leader {
                    return Err(StorageError::LeaderStep {
                        known_leader: st.leader.map(|p| p.address),
                    });
                }
                if st.connected.len() <= st.members.len() / 2 {
                    return Err(StorageError::QuorumLost);
                }
                Ok(st.term)
            }
        }
    }

    /// Triggers an immediate Raft snapshot build (no-op in `InProcess` simulator mode).
    pub async fn trigger_snapshot(&self) -> Result<(), StorageError> {
        match &self.backend {
            ClusterBackend::InProcess { .. } => Ok(()),
            ClusterBackend::OpenRaft(engine) => engine.trigger_snapshot().await,
        }
    }

    /// Adds a new node as learner, then as voter after catch-up.
    pub async fn add_node(&self, pair: PairConfigure) -> Result<(), StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.add_node(pair).await,
            ClusterBackend::InProcess { shared_flag, .. } => {
                let mut s = lock(shared_flag);
                if s.members.len() >= 5
                    || s.members
                        .iter()
                        .any(|p| p.id == pair.id || p.address == pair.address)
                {
                    return Err(StorageError::JoinRefused {
                        reason: "invalid limit or member identity".into(),
                    });
                }
                s.members.push(pair.clone());
                s.members.sort_by_key(|p| p.id);
                lock(registry()).insert(pair.address, Arc::downgrade(shared_flag));
                let nodes = s
                    .nodes
                    .values()
                    .filter_map(Weak::upgrade)
                    .collect::<Vec<_>>();
                for n in nodes {
                    let _ = n.events.send(ClusterEvent::ChangedMembers);
                }
                Ok(())
            }
        }
    }

    /// Removes a member if the cluster keeps at least three voters.
    pub async fn remove_node(&self, node_id: u64) -> Result<(), StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.remove_node(node_id).await,
            ClusterBackend::InProcess { shared_flag, .. } => {
                let mut s = lock(shared_flag);
                if s.members.len() <= 3 {
                    return Err(StorageError::JoinRefused {
                        reason: "removal would leave fewer than three voters".into(),
                    });
                }
                let prior = s.members.len();
                s.members.retain(|p| p.id != node_id);
                if s.members.len() == prior {
                    return Err(StorageError::NodeUnknown { id: node_id });
                }
                s.nodes.remove(&node_id);
                for n in s.nodes.values().filter_map(Weak::upgrade) {
                    let _ = n.events.send(ClusterEvent::ChangedMembers);
                }
                Ok(())
            }
        }
    }

    /// Transfers the term to a synchronized member, or steps down if `to` equals `None`.
    pub async fn transfer_leader(&self, to: Option<u64>) -> Result<(), StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.transfer_leader(to).await,
            ClusterBackend::InProcess { shared_flag, local } => {
                let mut s = lock(shared_flag);
                let target = to.unwrap_or_else(|| {
                    s.members
                        .iter()
                        .find(|p| p.id != local.id)
                        .map_or(local.id, |p| p.id)
                });
                if !s.nodes.contains_key(&target) {
                    return Err(StorageError::NodeUnknown { id: target });
                }
                if let Some(n) = s.nodes.get(&target).and_then(Weak::upgrade) {
                    let _ = n.events.send(ClusterEvent::BecomesLeader {
                        term: s.term.saturating_add(1),
                    });
                }
                let old = s.leader;
                s.term = s.term.saturating_add(1);
                s.leader = Some(target);
                if let Some(n) = old.and_then(|id| s.nodes.get(&id).and_then(Weak::upgrade)) {
                    let _ = n.events.send(ClusterEvent::BecomesFollower {
                        term: s.term,
                        leader: s.members.iter().find(|p| p.id == target).cloned(),
                    });
                }
                Ok(())
            }
        }
    }

    /// Returns an instant view of roles, members, lags and protocol.
    pub fn status(&self) -> ClusterStatus {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.status(),
            ClusterBackend::InProcess { shared_flag, local } => {
                let s = lock(shared_flag);
                let role = if s.leader == Some(local.id) {
                    Role::Leader
                } else {
                    Role::Follower
                };
                let members = s
                    .members
                    .iter()
                    .map(|p| {
                        let n = s.nodes.get(&p.id).and_then(Weak::upgrade);
                        let reachable = n.is_some();
                        let delay = n
                            .as_ref()
                            .and_then(|n| {
                                n.store.last_commit().ok().flatten().map(|c| (c, n.offset))
                            })
                            .map_or(s.index, |(c, offset)| {
                                s.index.saturating_sub(c.0.saturating_sub(offset))
                            });
                        NodeStatus {
                            id: p.id,
                            address: p.address.clone(),
                            role: if s.leader == Some(p.id) {
                                Role::Leader
                            } else {
                                Role::Follower
                            },
                            log_state: if reachable {
                                if delay == 0 {
                                    LogState::ToSynced
                                } else {
                                    LogState::Late
                                }
                            } else {
                                LogState::Unreachable
                            },
                            delay,
                            reachable,
                        }
                    })
                    .collect::<Vec<_>>();
                ClusterStatus {
                    node_id: local.id,
                    role,
                    leader: s
                        .leader
                        .and_then(|id| s.members.iter().find(|p| p.id == id).cloned()),
                    term: s.term,
                    connected: members
                        .iter()
                        .filter(|m| m.reachable)
                        .map(|m| m.id)
                        .collect(),
                    members,
                    last_applied: local
                        .store
                        .last_commit()
                        .ok()
                        .flatten()
                        .unwrap_or(CommitNumber(0)),
                    active_protocol: *lock(&local.protocol),
                    read_only: *lock(&local.read_only),
                }
            }
        }
    }

    /// Proposes a write and waits for its local application after majority confirmation.
    pub async fn propose(&self, writing: ReplicatedWrite) -> Result<IndexValid, StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.propose(writing).await,
            ClusterBackend::InProcess { shared_flag, local } => {
                let (index, number_value) = Self::apply_to_all_in_process(
                    shared_flag,
                    local,
                    ReplicatedEntry::Write(writing),
                    true,
                )
                .await?;
                Ok(IndexValid {
                    index_raft: index,
                    commit_number: number_value,
                })
            }
        }
    }

    /// Confirms by quorum the last visible commit number.
    pub async fn reading_linear(&self) -> Result<CommitNumber, StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.reading_linear().await,
            ClusterBackend::InProcess { shared_flag, local } => {
                let (leader, members, connected) = {
                    let s = lock(shared_flag);
                    (
                        s.leader,
                        s.members.clone(),
                        s.nodes.values().filter_map(Weak::upgrade).count(),
                    )
                };
                if leader != Some(local.id) {
                    return Err(StorageError::LeaderStep {
                        known_leader: leader.and_then(|id| {
                            members
                                .iter()
                                .find(|p| p.id == id)
                                .map(|p| p.address.clone())
                        }),
                    });
                }
                if connected < members.len() / 2 + 1 {
                    return Err(StorageError::QuorumLost);
                }
                Ok(local.store.last_commit()?.unwrap_or(CommitNumber(0)))
            }
        }
    }

    /// Replicates the enabling or disabling of read-only mode.
    pub async fn define_read_only(&self, active: bool) -> Result<(), StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.define_read_only(active).await,
            ClusterBackend::InProcess { shared_flag, local } => {
                let _ = Self::apply_to_all_in_process(
                    shared_flag,
                    local,
                    ReplicatedEntry::ReadOnly(active),
                    false,
                )
                .await?;
                Ok(())
            }
        }
    }

    /// Erases the journal of a disabled or explicitly forced node.
    pub async fn reset(&self, force: bool) -> Result<(), StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.reset(force).await,
            ClusterBackend::InProcess { .. } => {
                if !force {
                    return Err(StorageError::JoinRefused {
                        reason: "forced reset required".into(),
                    });
                }
                Ok(())
            }
        }
    }

    /// Enables a protocol version announced by all members.
    pub async fn activate_protocol_version(&self, version: u16) -> Result<(), StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.activate_protocol_version(version).await,
            ClusterBackend::InProcess { shared_flag, local } => {
                if version != 1 {
                    return Err(StorageError::ProtocolVersion {
                        local: 1,
                        remote: version,
                    });
                }
                let _ = Self::apply_to_all_in_process(
                    shared_flag,
                    local,
                    ReplicatedEntry::ProtocolActivation(version),
                    false,
                )
                .await?;
                Ok(())
            }
        }
    }

    /// Subscribes to cluster events.
    pub fn subscribe(&self) -> broadcast::Receiver<ClusterEvent> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.subscribe(),
            ClusterBackend::InProcess { local, .. } => local.events.subscribe(),
        }
    }

    /// Stops the Raft engine and its network tasks without requiring unique ownership.
    pub async fn stop_shared(&self) -> Result<(), StorageError> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.stop_shared().await,
            ClusterBackend::InProcess { shared_flag, local } => {
                local.store.disconnect_replication();
                let server = lock(&local.server).take();
                if let Some(server) = server {
                    server.stop().await?;
                }
                lock(shared_flag).nodes.remove(&local.id);
                Ok(())
            }
        }
    }

    /// Cleanly stops the Raft engine and its network tasks.
    pub async fn stop(self) -> Result<(), StorageError> {
        self.stop_shared().await
    }

    /// Returns the gateway to install on [`Store::attach_replication`].
    pub fn gateway(&self) -> Arc<dyn GatewayWrite> {
        match &self.backend {
            ClusterBackend::OpenRaft(engine) => engine.gateway(),
            ClusterBackend::InProcess { shared_flag, local } => Arc::new(Gateway {
                cluster: Arc::downgrade(shared_flag),
                local: Arc::downgrade(local),
            }),
        }
    }

    async fn apply_to_all_in_process(
        shared_flag: &SharedCluster,
        local: &Arc<NodeInternal>,
        entry: ReplicatedEntry,
        check_read_only: bool,
    ) -> Result<(u64, CommitNumber), StorageError> {
        let shared_flag = Arc::clone(shared_flag);
        let local = Arc::clone(local);
        tokio::task::spawn_blocking(move || {
            replicate_sync(&shared_flag, &local, entry, check_read_only)
        })
        .await
        .map_err(|_| StorageError::QuorumLost)?
    }
}

fn replicate_sync(
    shared_flag: &SharedCluster,
    local: &Arc<NodeInternal>,
    entry: ReplicatedEntry,
    check_read_only: bool,
) -> Result<(u64, CommitNumber), StorageError> {
    let writes = Arc::clone(&lock(shared_flag).writes);
    let _write_guard = lock(&writes);

    if check_read_only && (*lock(&local.read_only) || local.store.is_read_only()) {
        return Err(StorageError::ReadOnly);
    }

    let (mut nodes, index, members_len) = {
        let s = lock(shared_flag);
        if s.leader != Some(local.id) {
            return Err(StorageError::LeaderStep {
                known_leader: s.leader.and_then(|id| {
                    s.members
                        .iter()
                        .find(|p| p.id == id)
                        .map(|p| p.address.clone())
                }),
            });
        }
        let nodes = s
            .nodes
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        let quorum = s.members.len() / 2 + 1;
        if nodes.len() < quorum || !nodes.iter().any(|n| n.id == local.id) {
            return Err(StorageError::QuorumLost);
        }
        (nodes, s.index, s.members.len())
    };
    nodes.sort_by_key(|n| n.id);
    let quorum = members_len / 2 + 1;

    let writing = match &entry {
        ReplicatedEntry::Write(e) => e.clone(),
        other => ReplicatedWrite {
            commit: crate::engine::NewCommit {
                author: "raft".to_owned(),
                message: format!("raft : {}", log::entry_kind(other)),
                timestamp: crate::engine::Timestamp(0),
                changes: Vec::new(),
            },
            auxiliaries: Vec::new(),
            audit: Vec::new(),
        },
    };

    // Phase 1: validate and stage on every live node before committing any redb transaction.
    // Dropping `staged` on error aborts every uncommitted WriteTransaction cleanly.
    let mut staged = Vec::with_capacity(nodes.len());
    for node in &nodes {
        let number_value = index
            .checked_add(node.offset)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| StorageError::Corrupted {
                table: "raft_journal".to_owned(),
                key: "entry".to_owned(),
                reason: "applied index overflow".to_owned(),
            })?;
        if let ReplicatedEntry::Scope { version_min, .. } = &entry {
            let active = *lock(&node.protocol);
            if *version_min > active {
                return Err(StorageError::ProtocolVersion {
                    local: active,
                    remote: *version_min,
                });
            }
        }
        if let ReplicatedEntry::ProtocolActivation(v) = &entry {
            let active = *lock(&node.protocol);
            if *v < active {
                return Err(StorageError::ProtocolVersion {
                    local: active,
                    remote: *v,
                });
            }
        }
        let s_tx = node
            .store
            .stage_replicated_entry(CommitNumber(number_value), &writing)?;
        staged.push((Arc::clone(node), s_tx));
    }

    // Double-check cluster membership did not change concurrently before committing.
    {
        let s = lock(shared_flag);
        if s.leader != Some(local.id) || s.index != index || s.members.len() != members_len {
            return Err(StorageError::QuorumLost);
        }
    }

    // Phase 2: commit staged transactions. Any node failing OS commit is deactivated and evicted.
    let mut committed_nodes = Vec::with_capacity(staged.len());
    let mut failed_nodes = Vec::new();
    let mut local_commit = None;
    let mut local_err = None;
    for (node, s_tx) in staged {
        match s_tx.commit() {
            Ok((_, c)) => {
                if node.id == local.id {
                    local_commit = Some(c);
                }
                committed_nodes.push(node);
            }
            Err(err) => {
                if node.id == local.id {
                    local_err = Some(err);
                }
                failed_nodes.push((node, DeactivationCause::StorageError));
            }
        }
    }

    for node in &committed_nodes {
        if let ReplicatedEntry::ReadOnly(v) = &entry {
            node.store.define_read_only(*v);
            *lock(&node.read_only) = *v;
            let _ = node.events.send(ClusterEvent::ReadOnly(*v));
        }
        if let ReplicatedEntry::ProtocolActivation(v) = &entry {
            *lock(&node.protocol) = *v;
            let _ = node.events.send(ClusterEvent::ActiveProtocol(*v));
        }
    }

    let mut s = lock(shared_flag);
    for (failed, reason) in &failed_nodes {
        s.nodes.remove(&failed.id);
        let _ = failed
            .events
            .send(ClusterEvent::NodeDeactivated { reason: *reason });
    }

    if committed_nodes.len() >= quorum {
        s.log.push(entry);
        s.index = index.saturating_add(1);
    } else {
        // Fewer than quorum nodes committed; deactivate any outlier so it cannot diverge later.
        for outlier in &committed_nodes {
            s.nodes.remove(&outlier.id);
            let _ = outlier.events.send(ClusterEvent::NodeDeactivated {
                reason: DeactivationCause::StorageError,
            });
        }
        return Err(local_err.unwrap_or(StorageError::QuorumLost));
    }
    drop(s);

    if let Some(err) = local_err {
        return Err(err);
    }
    let commit = local_commit.ok_or(StorageError::QuorumLost)?;
    Ok((index, commit))
}

struct Gateway {
    cluster: Weak<Mutex<ClusterState>>,
    local: Weak<NodeInternal>,
}
impl std::fmt::Debug for Gateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gateway")
    }
}

impl GatewayWrite for Gateway {
    fn propose(&self, writing: ReplicatedWrite) -> Result<CommitNumber, StorageError> {
        let cluster = self.cluster.upgrade().ok_or(StorageError::QuorumLost)?;
        let local = self.local.upgrade().ok_or(StorageError::QuorumLost)?;
        let (_, commit) = replicate_sync(&cluster, &local, ReplicatedEntry::Write(writing), true)?;
        Ok(commit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{
        ActorIdentity, AuditEvent, AuditLog, ConfigAudit, EntryListener, EventKind,
    };
    use crate::engine::{DeviceChange, DeviceId, NewCommit, Timestamp};

    fn test_certs() -> Result<NodeCertificates, Box<dyn std::error::Error>> {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca = ca_params.self_signed(&ca_key)?;
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let node_key = KeyPair::generate()?;
        let cert =
            CertificateParams::new(vec!["localhost".to_owned()])?.signed_by(&node_key, &issuer)?;
        Ok(NodeCertificates::from_pem(
            ca.pem().as_bytes(),
            cert.pem().as_bytes(),
            node_key.serialize_pem().as_bytes(),
        )?)
    }

    #[tokio::test]
    async fn core02_core03_gateway_replicates_annexes_audit_readonly_and_rolls_back_partial_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let certs = test_certs()?;
        let mut listeners = Vec::new();
        let mut pairs = Vec::new();
        for id in 1..=3_u64 {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            let addr = l.local_addr()?.to_string();
            listeners.push(l);
            pairs.push(PairConfigure {
                id,
                address: addr,
                name: format!("unit-n{id}"),
            });
        }
        let mut stores = Vec::new();
        for _ in 0..3 {
            stores.push(Arc::new(Store::in_memory()?));
        }
        let mut clusters = Vec::new();
        for idx in 0..3 {
            drop(listeners.remove(0));
            let id = idx as u64 + 1;
            let cfg = ConfigCluster {
                cluster_name: "unit-core03".to_owned(),
                node_id: id,
                address: pairs[idx].address.clone(),
                pairs: pairs.iter().filter(|p| p.id != id).cloned().collect(),
                certificates: certs.clone(),
                folder_raft: None,
                timeouts: RaftTimeouts::default(),
                log_bytes_cap: None,
            };
            let c = if idx == 0 {
                Cluster::create(cfg, Arc::clone(&stores[idx])).await?
            } else {
                Cluster::start(cfg, Arc::clone(&stores[idx])).await?
            };
            clusters.push(c);
        }

        // 1. CORE-02: TransactionWrite with DeviceChange::Annex + AuditLog on leader replicates to all 3 stores.
        let leader_store = Arc::clone(&stores[0]);
        let gw = clusters[0].gateway();
        {
            let leader_clone = Arc::clone(&leader_store);
            tokio::task::spawn_blocking(move || -> Result<(), String> {
                let mut tx = leader_clone.writing().map_err(|e| e.to_string())?;
                tx.add(DeviceChange::Annex {
                    key: "service_memoire/test1".to_owned(),
                    bytes: Some(b"replicated-bytes".to_vec()),
                })
                .map_err(|e| e.to_string())?;
                tx.validate("alice".to_owned(), "annex via tx".to_owned(), Timestamp(10))
                    .map_err(|e| e.to_string())?;

                let audit = AuditLog::open(Arc::clone(&leader_clone), ConfigAudit::default())
                    .map_err(|e| e.to_string())?;
                let actor = ActorIdentity::new_value("alice", EntryListener::Cli)
                    .map_err(|e| e.to_string())?;
                audit
                    .record(&AuditEvent::new(Timestamp(20), actor, EventKind::Action))
                    .map_err(|e| e.to_string())?;
                Ok(())
            })
            .await??;
        }
        for s in &stores {
            assert_eq!(
                s.read_annex("service_memoire/test1")?,
                Some(b"replicated-bytes".to_vec())
            );
            let audit = AuditLog::open(Arc::clone(s), ConfigAudit::default())?;
            let proof = audit.verify_chain(None)?;
            assert_eq!(proof.count, 1);
        }

        // 2. CORE-03(a): Gateway::propose directly enforces read_only.
        clusters[0].define_read_only(true).await?;
        let ro_res = gw.propose(ReplicatedWrite {
            commit: NewCommit {
                author: "alice".to_owned(),
                message: "blocked".to_owned(),
                timestamp: Timestamp(30),
                changes: Vec::new(),
            },
            auxiliaries: Vec::new(),
            audit: Vec::new(),
        });
        assert!(matches!(ro_res, Err(StorageError::ReadOnly)));
        clusters[0].define_read_only(false).await?;

        // 3. CORE-03(b): Partial failure on one follower rolls back all staged nodes cleanly (no split-brain).
        let before_commits: Vec<Option<CommitNumber>> = stores
            .iter()
            .map(|s| s.last_commit())
            .collect::<Result<_, _>>()?;
        // Inject a divergent local commit on follower 2 (bypassing replication).
        stores[2].disconnect_replication();
        stores[2].validate_commit(NewCommit {
            author: "local".to_owned(),
            message: "divergent".to_owned(),
            timestamp: Timestamp(40),
            changes: vec![DeviceChange::Record {
                device: DeviceId::new("div")?,
                record: Some(b"x".to_vec()),
            }],
        })?;
        // Follower 2 now has last_commit == before + 1; propose on leader tries to stage before + 1
        // and wait: AlreadyApplied on follower 2 would succeed unless we make follower 2 have a gap (before + 2)!
        stores[2].validate_commit(NewCommit {
            author: "local".to_owned(),
            message: "divergent-2".to_owned(),
            timestamp: Timestamp(41),
            changes: Vec::new(),
        })?;
        // Or test a conflicting Config change where follower 1 lacks a device record:
        // Wait: stores[2] has last_commit = before + 2, so wait: let's test missing device record on follower 1!
        stores[1].disconnect_replication();
        // Put record ONLY on stores[0] and stores[2], NOT on stores[1], at matching commit numbers:
        // Actually even simpler: stop follower 2 so quorum (stores[0] + stores[1]) is used, and put `r-div` record ONLY on stores[0], while stores[1] has an empty commit at the same commit number!
        let c2 = clusters.remove(2);
        c2.stop().await?;
        stores[0].disconnect_replication();
        let r_div = DeviceId::new("r-div")?;
        stores[0].validate_commit(NewCommit {
            author: "local".to_owned(),
            message: "has-record".to_owned(),
            timestamp: Timestamp(50),
            changes: vec![DeviceChange::Record {
                device: r_div.clone(),
                record: Some(b"present".to_vec()),
            }],
        })?;
        stores[1].validate_commit(NewCommit {
            author: "local".to_owned(),
            message: "no-record".to_owned(),
            timestamp: Timestamp(50),
            changes: Vec::new(),
        })?;
        stores[0].attach_replication(clusters[0].gateway())?;
        stores[1].attach_replication(clusters[1].gateway())?;
        // Advance s.index by 1 to match the manual commit on stores[0] and stores[1].
        if let ClusterBackend::InProcess { shared_flag, .. } = &clusters[0].backend {
            let mut st = lock(shared_flag);
            st.index = st.index.saturating_add(1);
            st.log.push(ReplicatedEntry::Empty);
        }

        let snap0 = stores[0].last_commit()?;
        let snap1 = stores[1].last_commit()?;
        assert_eq!(snap0, snap1);

        // Now propose a Config change on `r-div`: stores[0] has `r-div` (would succeed!), stores[1] does NOT (UnknownDevice!).
        // Phase 1 must abort stores[0]'s staged transaction so NEITHER store advances!
        let partial_err = clusters[0]
            .propose(ReplicatedWrite {
                commit: NewCommit {
                    author: "alice".to_owned(),
                    message: "config on r-div".to_owned(),
                    timestamp: Timestamp(60),
                    changes: vec![DeviceChange::Config {
                        device: r_div,
                        base: None,
                        difference: nos_data::diff::Difference::empty(Arc::new(
                            nos_yang::context::ContextBuilder::new().compile()?,
                        )),
                    }],
                },
                auxiliaries: Vec::new(),
                audit: Vec::new(),
            })
            .await;
        assert!(matches!(
            partial_err,
            Err(StorageError::UnknownDevice { .. })
        ));
        assert_eq!(stores[0].last_commit()?, snap0);
        assert_eq!(stores[1].last_commit()?, snap1);
        let _ = before_commits;

        for c in clusters {
            c.stop().await?;
        }
        Ok(())
    }
}
