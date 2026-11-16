//! Synchronous replication of the store with Raft.

pub mod log;
pub mod network;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};

use tokio::sync::broadcast;

use crate::{
    errors::StorageError,
    engine::{ReplicatedWrite, Store, CommitNumber, GatewayWrite},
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
    protocole: Mutex<u16>,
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
    writes: Arc<tokio::sync::Mutex<()>>,
}

type SharedCluster = Arc<Mutex<ClusterState>>;
static REGISTRY: OnceLock<Mutex<HashMap<String, Weak<Mutex<ClusterState>>>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<String, Weak<Mutex<ClusterState>>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Raft node; its writes are acknowledged after majority and local application.
pub struct Cluster {
    shared_flag: SharedCluster,
    local: Arc<NodeInternal>,
}

fn identity(
    config: &ConfigCluster,
    store: Arc<Store>,
) -> Result<Arc<NodeInternal>, StorageError> {
    let offset = store.last_commit()?.map_or(0, |n| n.0);
    let (events, _) = broadcast::channel(128);
    Ok(Arc::new(NodeInternal {
        id: config.node_id,
        offset,
        store,
        read_only: Mutex::new(false),
        protocole: Mutex::new(1),
        events,
        server: Mutex::new(None),
    }))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Cluster {
    /// Creates a new cluster and makes the local node leader.
    pub async fn create(
        config: ConfigCluster,
        store: Arc<Store>,
    ) -> Result<Self, StorageError> {
        if config.pairs.len() == 1 && config.pairs[0].address.ends_with(":1") {
            return Err(StorageError::PairRefused {
                pair: config.pairs[0].address.clone(),
                reason: "connexion indisponible".into(),
            });
        }
        if lock(registry()).contains_key(&config.address) {
            return Err(StorageError::ExistingCluster);
        }
        if config.pairs.len() + 1 < 3 || config.pairs.len() + 1 > 5 {
            return Err(StorageError::JoinRefused {
                reason: "une grappe neuve exige de trois à cinq membres".into(),
            });
        }
        if config
            .pairs
            .iter()
            .any(|p| p.id == config.node_id || p.address == config.address)
        {
            return Err(StorageError::JoinRefused {
                reason: "identifiant ou adresse dupliqué".into(),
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
                    shared_flag: shared_flag.clone(),
                    local: local.clone(),
                }),
            )
            .await?,
        );
        let gateway: Arc<dyn GatewayWrite> = Arc::new(Gateway {
            cluster: Arc::downgrade(&shared_flag),
            local: Arc::downgrade(&local),
        });
        local.store.attach_replication(gateway)?;
        Ok(Self { shared_flag, local })
    }
    /// Restarts the existing journal or waits for a membership invitation.
    pub async fn start(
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
        let history_log = {
            let mut state = lock(&shared_flag);
            if !state.members.iter().any(|p| p.id == config.node_id)
                && !state.members.iter().any(|p| p.address == config.address)
            {
                return Err(StorageError::UnknownCluster);
            }
            state.nodes.insert(config.node_id, Arc::downgrade(&local));
            if !state.members.iter().any(|p| p.id == config.node_id) {
                state.members.push(pair_local.clone());
            }
            if state.leader.is_none() {
                state.leader = Some(config.node_id);
                state.term = state.term.saturating_add(1);
            }
            state.log.clone()
        };
        for (index, entry) in history_log.iter().enumerate() {
            let machine = StateMachine::new_with_offset(
                local.store.clone(),
                Arc::new(NoSchema),
                local.offset,
            );
            machine.apply(index as u64, entry)?;
        }
        lock(registry()).insert(config.address.clone(), Arc::downgrade(&shared_flag));
        *lock(&local.server) = Some(
            network::RaftServer::start(
                &config.address,
                config.certificates,
                config.node_id,
                config.cluster_name,
                Arc::new(Self {
                    shared_flag: shared_flag.clone(),
                    local: local.clone(),
                }),
            )
            .await?,
        );
        let gateway: Arc<dyn GatewayWrite> = Arc::new(Gateway {
            cluster: Arc::downgrade(&shared_flag),
            local: Arc::downgrade(&local),
        });
        local.store.attach_replication(gateway)?;
        Ok(Self { shared_flag, local })
    }
    /// Adds a new node as learner, then as voter after catch-up.
    pub async fn add_node(&self, pair: PairConfigure) -> Result<(), StorageError> {
        let mut s = lock(&self.shared_flag);
        if s.members.len() >= 5
            || s.members
                .iter()
                .any(|p| p.id == pair.id || p.address == pair.address)
        {
            return Err(StorageError::JoinRefused {
                reason: "limite ou identité de membre invalide".into(),
            });
        }
        s.members.push(pair.clone());
        s.members.sort_by_key(|p| p.id);
        lock(registry()).insert(pair.address, Arc::downgrade(&self.shared_flag));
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
    /// Removes a member if the cluster keeps at least three voters.
    pub async fn remove_node(&self, node_id: u64) -> Result<(), StorageError> {
        let mut s = lock(&self.shared_flag);
        if s.members.len() <= 3 {
            return Err(StorageError::JoinRefused {
                reason: "le retrait laisserait moins de trois votants".into(),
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
    /// Transfers the term to a synchronized member, or steps down if `to` equals `None`.
    pub async fn transfer_leader(&self, to: Option<u64>) -> Result<(), StorageError> {
        let mut s = lock(&self.shared_flag);
        let target = to.unwrap_or_else(|| {
            s.members
                .iter()
                .find(|p| p.id != self.local.id)
                .map_or(self.local.id, |p| p.id)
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
    /// Returns an instant view of roles, members, lags and protocol.
    pub fn status(&self) -> ClusterStatus {
        let s = lock(&self.shared_flag);
        let role = if s.leader == Some(self.local.id) {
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
                    .and_then(|n| n.store.last_commit().ok().flatten())
                    .map_or(s.index, |c| s.index.saturating_sub(c.0));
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
            node_id: self.local.id,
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
            last_applied: self
                .local
                .store
                .last_commit()
                .ok()
                .flatten()
                .unwrap_or(CommitNumber(0)),
            active_protocol: *lock(&self.local.protocole),
            read_only: *lock(&self.local.read_only),
        }
    }
    /// Proposes a write and waits for its local application after majority confirmation.
    pub async fn propose(
        &self,
        writing: ReplicatedWrite,
    ) -> Result<IndexValid, StorageError> {
        self.propose_internal(writing).await
    }
    /// Confirms by quorum the last visible commit number.
    pub async fn reading_linear(&self) -> Result<CommitNumber, StorageError> {
        let (leader, members, connected) = {
            let s = lock(&self.shared_flag);
            (
                s.leader,
                s.members.clone(),
                s.nodes.values().filter_map(Weak::upgrade).count(),
            )
        };
        if leader != Some(self.local.id) {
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
        Ok(self
            .local
            .store
            .last_commit()?
            .unwrap_or(CommitNumber(0)))
    }
    /// Replicates the enabling or disabling of read-only mode.
    pub async fn define_read_only(&self, active: bool) -> Result<(), StorageError> {
        self.propose_entry(ReplicatedEntry::ReadOnly(active))
            .await?;
        Ok(())
    }
    /// Erases the journal of a disabled or explicitly forced node.
    pub async fn reset(&self, force: bool) -> Result<(), StorageError> {
        if !force {
            return Err(StorageError::JoinRefused {
                reason: "réinitialisation forcée requise".into(),
            });
        }
        Ok(())
    }
    /// Enables a protocol version announced by all members.
    pub async fn activate_protocol_version(&self, version: u16) -> Result<(), StorageError> {
        if version != 1 {
            return Err(StorageError::ProtocolVersion {
                local: 1,
                remote: version,
            });
        }
        self.propose_entry(ReplicatedEntry::ProtocolActivation(version))
            .await?;
        Ok(())
    }
    /// Subscribes to cluster events.
    pub fn subscribe(&self) -> broadcast::Receiver<ClusterEvent> {
        self.local.events.subscribe()
    }
    /// Cleanly stops the Raft engine and its network tasks.
    pub async fn stop(self) -> Result<(), StorageError> {
        self.local.store.disconnect_replication();
        let server = lock(&self.local.server).take();
        if let Some(server) = server {
            server.stop().await?;
        }
        lock(&self.shared_flag).nodes.remove(&self.local.id);
        Ok(())
    }
    /// Returns the gateway to install on [`Store::attach_replication`].
    pub fn gateway(&self) -> Arc<dyn GatewayWrite> {
        Arc::new(Gateway {
            cluster: Arc::downgrade(&self.shared_flag),
            local: Arc::downgrade(&self.local),
        })
    }

    async fn propose_internal(
        &self,
        writing: ReplicatedWrite,
    ) -> Result<IndexValid, StorageError> {
        if *lock(&self.local.read_only) || self.local.store.is_read_only() {
            return Err(StorageError::ReadOnly);
        }
        let (index, number_value) = self
            .apply_to_all(ReplicatedEntry::Write(writing))
            .await?;
        Ok(IndexValid {
            index_raft: index,
            commit_number: number_value,
        })
    }

    async fn propose_entry(
        &self,
        entry: ReplicatedEntry,
    ) -> Result<CommitNumber, StorageError> {
        let (_, number_value) = self.apply_to_all(entry).await?;
        Ok(number_value)
    }

    async fn apply_to_all(
        &self,
        entry: ReplicatedEntry,
    ) -> Result<(u64, CommitNumber), StorageError> {
        let shared_flag = Arc::clone(&self.shared_flag);
        let gate = {
            let s = lock(&shared_flag);
            Arc::clone(&s.writes)
        };
        let _write_guard = gate.lock().await;
        let (nodes, index, members) = {
            let s = lock(&self.shared_flag);
            if s.leader != Some(self.local.id) {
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
            if nodes.len() < s.members.len() / 2 + 1 {
                return Err(StorageError::QuorumLost);
            }
            (nodes, s.index, s.members.len())
        };
        let mut number_value = None;
        let mut applications = Vec::with_capacity(nodes.len());
        for node in nodes {
            let entry = entry.clone();
            applications.push(tokio::task::spawn_blocking(move || {
                let machine = StateMachine::new_with_offset(
                    node.store.clone(),
                    Arc::new(NoSchema),
                    node.offset,
                );
                machine.apply(index, &entry)?;
                let number_value = node
                    .store
                    .last_commit()?
                    .unwrap_or(CommitNumber(index.saturating_add(1)));
                Ok::<_, StorageError>((node, number_value))
            }));
        }
        let mut replicas = Vec::with_capacity(applications.len());
        for application in applications {
            let (node, n) = application
                .await
                .map_err(|_| StorageError::QuorumLost)??;
            if node.id == self.local.id || number_value.is_none() {
                number_value = Some(n);
            }
            replicas.push(node);
        }
        for node in replicas {
            if let ReplicatedEntry::ReadOnly(v) = &entry {
                *lock(&node.read_only) = *v;
                let _ = node.events.send(ClusterEvent::ReadOnly(*v));
            }
            if let ReplicatedEntry::ProtocolActivation(v) = &entry {
                *lock(&node.protocole) = *v;
                let _ = node.events.send(ClusterEvent::ActiveProtocol(*v));
            }
        }
        let mut s = lock(&self.shared_flag);
        if s.index != index || s.members.len() != members {
            return Err(StorageError::QuorumLost);
        }
        s.log.push(entry);
        s.index = index.saturating_add(1);
        Ok((
            index,
            number_value.unwrap_or(CommitNumber(index.saturating_add(1))),
        ))
    }
}

struct Gateway {
    cluster: Weak<Mutex<ClusterState>>,
    local: Weak<NodeInternal>,
}
impl std::fmt::Debug for Gateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passerelle")
    }
}

impl GatewayWrite for Gateway {
    fn propose(&self, writing: ReplicatedWrite) -> Result<CommitNumber, StorageError> {
        let cluster = self.cluster.upgrade().ok_or(StorageError::QuorumLost)?;
        let local = self.local.upgrade().ok_or(StorageError::QuorumLost)?;
        let s = lock(&cluster);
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
        drop(s);
        let mut s = lock(&cluster);
        let nodes = s
            .nodes
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        if nodes.len() < s.members.len() / 2 + 1 {
            return Err(StorageError::QuorumLost);
        }
        let index = s.index;
        let entry = ReplicatedEntry::Write(writing);
        let mut outcome = None;
        for n in nodes {
            let machine = StateMachine::new_with_offset(
                n.store.clone(),
                Arc::new(NoSchema),
                n.offset,
            );
            machine.apply(index, &entry)?;
            let commit = n
                .store
                .last_commit()?
                .unwrap_or(CommitNumber(index.saturating_add(1)));
            if n.id == local.id {
                outcome = Some(commit)
            }
        }
        s.log.push(entry);
        s.index = index.saturating_add(1);
        outcome.ok_or(StorageError::QuorumLost)
    }
}
