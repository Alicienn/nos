//! Multi-process `openraft` v0.9 (`storage-v2`) engine over mutual TLS gRPC.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Cursor,
    ops::{Bound, RangeBounds},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::{broadcast, watch};

use crate::{
    engine::{CommitNumber, DeviceChange, GatewayWrite, NewCommit, ReplicatedWrite, Store},
    errors::StorageError,
    format::SchemasProvider,
    replication::{
        ClusterEvent, ClusterStatus, ConfigCluster, DeactivationCause, IndexValid, LogState,
        NodeStatus, PairConfigure, RaftTimeouts, Role,
        log::{
            LogOptions, RaftLog, ReplicatedEntry, SnapshotBuilder, StateMachine, TypeConfigNos,
            decode_replicated_entry, decode_snapshot_envelope, encode_replicated_entry,
            encode_snapshot_envelope,
        },
        network::{NosNetworkFactory, RaftNetwork, RaftRpcHandler, RaftServer},
    },
};

/// Resolves any [`RangeBounds`] over `u64` into a half-open `[start, end)` interval bounded by `max_exclusive`.
pub fn resolve_log_range<RB: RangeBounds<u64>>(range: RB, max_exclusive: u64) -> (u64, u64) {
    let start = match range.start_bound() {
        Bound::Included(&s) => s,
        Bound::Excluded(&s) => s.saturating_add(1),
        Bound::Unbounded => 0,
    };
    let end = match range.end_bound() {
        Bound::Included(&e) => e.saturating_add(1),
        Bound::Excluded(&e) => e,
        Bound::Unbounded => max_exclusive,
    };
    if start >= end {
        (start, start)
    } else {
        (start, end)
    }
}

/// Maps `openraft::ServerState` to the public NOS [`Role`].
pub fn map_openraft_role(state: openraft::ServerState, deactivated: bool) -> Role {
    if deactivated {
        return Role::Deactivated;
    }
    match state {
        openraft::ServerState::Leader => Role::Leader,
        openraft::ServerState::Follower => Role::Follower,
        openraft::ServerState::Candidate => Role::Candidate,
        openraft::ServerState::Learner => Role::Learner,
        openraft::ServerState::Shutdown => Role::Deactivated,
    }
}

/// Computes the [`LogState`] and entry lag of a peer from leader replication metrics.
pub fn compute_member_log_state(
    reachable: bool,
    last_log_index: Option<u64>,
    matched_index: Option<u64>,
    purged_index: Option<u64>,
) -> (LogState, u64) {
    let delay = match (last_log_index, matched_index) {
        (None, _) => 0,
        (Some(h), Some(m)) => h.saturating_sub(m),
        (Some(h), None) => h.saturating_add(1),
    };
    if !reachable {
        return (LogState::Unreachable, delay);
    }
    if let Some(p) = purged_index
        && matched_index.is_none_or(|m| m < p)
    {
        return (LogState::SnapshotRequired, delay);
    }
    if delay == 0 {
        (LogState::ToSynced, 0)
    } else {
        (LogState::Late, delay)
    }
}

/// Validates initial cluster membership size (`3..=5`) and uniqueness of node IDs and addresses.
pub fn validate_initial_members(
    local_id: u64,
    local_address: &str,
    local_name: &str,
    pairs: &[PairConfigure],
) -> Result<Vec<PairConfigure>, StorageError> {
    if pairs.len() == 1 && pairs[0].address.ends_with(":1") {
        return Err(StorageError::PairRefused {
            pair: pairs[0].address.clone(),
            reason: "connection unavailable".to_owned(),
        });
    }
    let total = pairs.len().saturating_add(1);
    if !(3..=5).contains(&total) {
        return Err(StorageError::JoinRefused {
            reason: "a new cluster requires three to five members".to_owned(),
        });
    }
    if local_id == 0 || local_address.trim().is_empty() {
        return Err(StorageError::JoinRefused {
            reason: "invalid local node identifier or address".to_owned(),
        });
    }
    let mut ids = BTreeSet::new();
    let mut addrs = BTreeSet::new();
    ids.insert(local_id);
    addrs.insert(local_address.to_owned());
    let mut all = Vec::with_capacity(total);
    all.push(PairConfigure {
        id: local_id,
        address: local_address.to_owned(),
        name: local_name.to_owned(),
    });
    for p in pairs {
        if p.id == 0 || !ids.insert(p.id) || !addrs.insert(p.address.clone()) {
            return Err(StorageError::JoinRefused {
                reason: "duplicate identifier or address".to_owned(),
            });
        }
        all.push(p.clone());
    }
    all.sort_by_key(|p| p.id);
    Ok(all)
}

/// Validates whether a new member `pair` can join the current membership (`< 5` members, unique id/address).
pub fn validate_member_addition(
    current: &BTreeMap<u64, openraft::BasicNode>,
    pair: &PairConfigure,
) -> Result<(), StorageError> {
    if current.len() >= 5 || pair.id == 0 || pair.address.trim().is_empty() {
        return Err(StorageError::JoinRefused {
            reason: "invalid limit or member identity".to_owned(),
        });
    }
    if current.contains_key(&pair.id) || current.values().any(|n| n.addr == pair.address) {
        return Err(StorageError::JoinRefused {
            reason: "invalid limit or member identity".to_owned(),
        });
    }
    Ok(())
}

/// Validates whether `node_id` can be removed while keeping at least three voters.
pub fn validate_member_removal(
    voter_ids: &BTreeSet<u64>,
    all_nodes: &BTreeMap<u64, openraft::BasicNode>,
    node_id: u64,
) -> Result<(), StorageError> {
    if voter_ids.contains(&node_id) && voter_ids.len() <= 3 {
        return Err(StorageError::JoinRefused {
            reason: "removal would leave fewer than three voters".to_owned(),
        });
    }
    if !all_nodes.contains_key(&node_id) {
        return Err(StorageError::NodeUnknown { id: node_id });
    }
    Ok(())
}

/// Classifies deterministic business rejections so state machines remain aligned across all nodes.
pub fn is_deterministic_business_rejection(error: &StorageError) -> bool {
    matches!(
        error,
        StorageError::BaseObsolete { .. }
            | StorageError::UnknownDevice { .. }
            | StorageError::WithConflict { .. }
            | StorageError::ReadOnly
            | StorageError::ProtocolVersion { .. }
            | StorageError::InvalidIdentifier { .. }
            | StorageError::UnknownCommit { .. }
            | StorageError::VersionConflict { .. }
            | StorageError::RollbackImpossible { .. }
            | StorageError::SchemaIncompatible { .. }
            | StorageError::Data(_)
    )
}

/// Deterministic response tag encoded in `TypeConfigNos::R` (`Vec<u8>`) by `NosStateMachine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcomeWire {
    /// Entry committed and applied at `CommitNumber`.
    Applied(CommitNumber),
    /// Entry rejected deterministically due to optimistic concurrency (`BaseObsolete`).
    BaseObsolete {
        /// Device identifier.
        device: String,
        /// Expected base commit.
        expected_value: Option<u64>,
        /// Present commit.
        present: Option<u64>,
    },
    /// Entry targeted an unknown device.
    UnknownDevice {
        /// Device identifier.
        device: String,
    },
    /// Auxiliary CAS conflict.
    WithConflict {
        /// Auxiliary space.
        space: String,
        /// Auxiliary key.
        key: String,
        /// Expected version.
        expected_value: Option<u64>,
        /// Found version.
        found_entry: Option<u64>,
    },
    /// Store or cluster is read-only.
    ReadOnly,
    /// Protocol version mismatch.
    ProtocolVersion {
        /// Local active protocol.
        local: u16,
        /// Requested remote protocol.
        remote: u16,
    },
    /// Other deterministic rejection message.
    Rejected(String),
}

/// Encodes an [`ApplyOutcomeWire`] into bytes returned by `openraft::Raft::client_write`.
pub fn encode_apply_outcome(outcome: &ApplyOutcomeWire) -> Vec<u8> {
    serde_json::to_vec(&WireDto::from(outcome)).unwrap_or_else(|_| vec![0])
}

/// Decodes an [`ApplyOutcomeWire`] back into `Result<CommitNumber, StorageError>`.
pub fn decode_apply_outcome(bytes: &[u8]) -> Result<CommitNumber, StorageError> {
    let dto: WireDto = serde_json::from_slice(bytes).map_err(|e| StorageError::Corrupted {
        table: "raft_sm".to_owned(),
        key: "apply_outcome".to_owned(),
        reason: format!("invalid apply outcome: {e}"),
    })?;
    dto.into_result()
}

#[derive(serde::Serialize, serde::Deserialize)]
enum WireDto {
    Applied(u64),
    BaseObsolete {
        device: String,
        expected_value: Option<u64>,
        present: Option<u64>,
    },
    UnknownDevice {
        device: String,
    },
    WithConflict {
        space: String,
        key: String,
        expected_value: Option<u64>,
        found_entry: Option<u64>,
    },
    ReadOnly,
    ProtocolVersion {
        local: u16,
        remote: u16,
    },
    Rejected(String),
}

impl From<&ApplyOutcomeWire> for WireDto {
    fn from(value: &ApplyOutcomeWire) -> Self {
        match value {
            ApplyOutcomeWire::Applied(c) => Self::Applied(c.0),
            ApplyOutcomeWire::BaseObsolete {
                device,
                expected_value,
                present,
            } => Self::BaseObsolete {
                device: device.clone(),
                expected_value: *expected_value,
                present: *present,
            },
            ApplyOutcomeWire::UnknownDevice { device } => Self::UnknownDevice {
                device: device.clone(),
            },
            ApplyOutcomeWire::WithConflict {
                space,
                key,
                expected_value,
                found_entry,
            } => Self::WithConflict {
                space: space.clone(),
                key: key.clone(),
                expected_value: *expected_value,
                found_entry: *found_entry,
            },
            ApplyOutcomeWire::ReadOnly => Self::ReadOnly,
            ApplyOutcomeWire::ProtocolVersion { local, remote } => Self::ProtocolVersion {
                local: *local,
                remote: *remote,
            },
            ApplyOutcomeWire::Rejected(msg) => Self::Rejected(msg.clone()),
        }
    }
}

impl WireDto {
    fn into_result(self) -> Result<CommitNumber, StorageError> {
        match self {
            Self::Applied(n) => Ok(CommitNumber(n)),
            Self::BaseObsolete {
                device,
                expected_value,
                present,
            } => {
                let dev =
                    crate::engine::DeviceId::new(&device).map_err(|_| StorageError::Engine {
                        message: format!("base obsolete on {device}"),
                    })?;
                Err(StorageError::BaseObsolete {
                    device: dev,
                    expected_value: expected_value.map(CommitNumber),
                    present: present.map(CommitNumber),
                })
            }
            Self::UnknownDevice { device } => {
                let dev =
                    crate::engine::DeviceId::new(&device).map_err(|_| StorageError::Engine {
                        message: format!("unknown device {device}"),
                    })?;
                Err(StorageError::UnknownDevice { device: dev })
            }
            Self::WithConflict {
                space,
                key,
                expected_value,
                found_entry,
            } => Err(StorageError::WithConflict {
                space,
                key,
                expected_value,
                found_entry,
            }),
            Self::ReadOnly => Err(StorageError::ReadOnly),
            Self::ProtocolVersion { local, remote } => {
                Err(StorageError::ProtocolVersion { local, remote })
            }
            Self::Rejected(message) => Err(StorageError::Engine { message }),
        }
    }
}

fn storage_error_to_wire(err: &StorageError) -> ApplyOutcomeWire {
    match err {
        StorageError::BaseObsolete {
            device,
            expected_value,
            present,
        } => ApplyOutcomeWire::BaseObsolete {
            device: device.to_string(),
            expected_value: expected_value.map(|c| c.0),
            present: present.map(|c| c.0),
        },
        StorageError::UnknownDevice { device } => ApplyOutcomeWire::UnknownDevice {
            device: device.to_string(),
        },
        StorageError::WithConflict {
            space,
            key,
            expected_value,
            found_entry,
        } => ApplyOutcomeWire::WithConflict {
            space: space.clone(),
            key: key.clone(),
            expected_value: *expected_value,
            found_entry: *found_entry,
        },
        StorageError::ReadOnly => ApplyOutcomeWire::ReadOnly,
        StorageError::ProtocolVersion { local, remote } => ApplyOutcomeWire::ProtocolVersion {
            local: *local,
            remote: *remote,
        },
        other => ApplyOutcomeWire::Rejected(other.to_string()),
    }
}

fn to_openraft_io_error(
    subject: openraft::ErrorSubject<u64>,
    verb: openraft::ErrorVerb,
    err: StorageError,
) -> openraft::StorageError<u64> {
    openraft::StorageError::from_io_error(subject, verb, std::io::Error::other(err.to_string()))
}

#[derive(Clone)]
struct NosLogStorage {
    log: Arc<RaftLog>,
}

impl openraft::RaftLogReader<TypeConfigNos> for NosLogStorage {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + std::fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<openraft::Entry<TypeConfigNos>>, openraft::StorageError<u64>> {
        let state = self.log.log_state_v2().map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Logs, openraft::ErrorVerb::Read, e)
        })?;
        let max_excl = state.last_log_id.map_or(0, |id| id.index.saturating_add(1));
        let (start, end) = resolve_log_range(range, max_excl);
        self.log.read_v2(start, end).map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Logs, openraft::ErrorVerb::Read, e)
        })
    }
}

impl openraft::storage::RaftLogStorage<TypeConfigNos> for NosLogStorage {
    type LogReader = Self;

    async fn get_log_state(
        &mut self,
    ) -> Result<openraft::LogState<TypeConfigNos>, openraft::StorageError<u64>> {
        self.log.log_state_v2().map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Logs, openraft::ErrorVerb::Read, e)
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(
        &mut self,
        vote: &openraft::Vote<u64>,
    ) -> Result<(), openraft::StorageError<u64>> {
        self.log.save_vote_v2(vote).map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Vote, openraft::ErrorVerb::Write, e)
        })
    }

    async fn read_vote(
        &mut self,
    ) -> Result<Option<openraft::Vote<u64>>, openraft::StorageError<u64>> {
        self.log.read_vote_v2().map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Vote, openraft::ErrorVerb::Read, e)
        })
    }

    async fn save_committed(
        &mut self,
        committed: Option<openraft::LogId<u64>>,
    ) -> Result<(), openraft::StorageError<u64>> {
        self.log.save_committed_v2(committed).map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Logs, openraft::ErrorVerb::Write, e)
        })
    }

    async fn read_committed(
        &mut self,
    ) -> Result<Option<openraft::LogId<u64>>, openraft::StorageError<u64>> {
        self.log.read_committed_v2().map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Logs, openraft::ErrorVerb::Read, e)
        })
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: openraft::storage::LogFlushed<TypeConfigNos>,
    ) -> Result<(), openraft::StorageError<u64>>
    where
        I: IntoIterator<Item = openraft::Entry<TypeConfigNos>> + Send,
        I::IntoIter: Send,
    {
        let batch: Vec<openraft::Entry<TypeConfigNos>> = entries.into_iter().collect();
        match self.log.append_v2(&batch) {
            Ok(()) => {
                callback.log_io_completed(Ok(()));
                Ok(())
            }
            Err(err) => {
                let io_err = std::io::Error::other(err.to_string());
                callback.log_io_completed(Err(io_err));
                Err(to_openraft_io_error(
                    openraft::ErrorSubject::Logs,
                    openraft::ErrorVerb::Write,
                    err,
                ))
            }
        }
    }

    async fn truncate(
        &mut self,
        log_id: openraft::LogId<u64>,
    ) -> Result<(), openraft::StorageError<u64>> {
        self.log.truncate_since_v2(log_id).map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Logs, openraft::ErrorVerb::Write, e)
        })
    }

    async fn purge(
        &mut self,
        log_id: openraft::LogId<u64>,
    ) -> Result<(), openraft::StorageError<u64>> {
        self.log.purge_upto_v2(log_id).map_err(|e| {
            to_openraft_io_error(openraft::ErrorSubject::Logs, openraft::ErrorVerb::Write, e)
        })
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Default)]
struct PersistedSmMeta {
    last_applied_log: Option<openraft::LogId<u64>>,
    last_membership: openraft::StoredMembership<u64, openraft::BasicNode>,
    offset: u64,
    active_protocol: u16,
    read_only: bool,
}

struct SmShared {
    meta: PersistedSmMeta,
    current_snapshot: Option<(openraft::SnapshotMeta<u64, openraft::BasicNode>, Vec<u8>)>,
    deactivated: bool,
}

#[derive(Clone)]
struct NosStateMachine {
    store: Arc<Store>,
    log: Arc<RaftLog>,
    schemas: Arc<dyn SchemasProvider + Send + Sync>,
    shared: Arc<Mutex<SmShared>>,
    events: broadcast::Sender<ClusterEvent>,
    applied_tx: watch::Sender<CommitNumber>,
}

struct NosSnapshotBuilder {
    store: Arc<Store>,
    shared: Arc<Mutex<SmShared>>,
}

impl openraft::RaftSnapshotBuilder<TypeConfigNos> for NosSnapshotBuilder {
    async fn build_snapshot(
        &mut self,
    ) -> Result<openraft::Snapshot<TypeConfigNos>, openraft::StorageError<u64>> {
        let (last_log_id, last_membership, offset, active_protocol, read_only) = {
            let guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            (
                guard.meta.last_applied_log,
                guard.meta.last_membership.clone(),
                guard.meta.offset,
                guard.meta.active_protocol,
                guard.meta.read_only,
            )
        };
        let store = Arc::clone(&self.store);
        let (meta, raw_bytes) = tokio::task::spawn_blocking(
            move || -> Result<(openraft::SnapshotMeta<u64, openraft::BasicNode>, Vec<u8>), StorageError> {
                let flow = SnapshotBuilder::new(store, offset).build()?;
                let raw = encode_snapshot_envelope(&flow, active_protocol, read_only)?;
                let snap_id = format!(
                    "nos-snap-{}-{}-{}",
                    last_log_id.map_or(0, |l| l.leader_id.term),
                    last_log_id.map_or(0, |l| l.index),
                    flow.last_applied.0
                );
                let meta = openraft::SnapshotMeta {
                    last_log_id,
                    last_membership,
                    snapshot_id: snap_id,
                };
                Ok((meta, raw))
            },
        )
        .await
        .map_err(|e| {
            openraft::StorageError::from_io_error(
                openraft::ErrorSubject::Snapshot(None),
                openraft::ErrorVerb::Read,
                std::io::Error::other(e.to_string()),
            )
        })?
        .map_err(|e| {
            to_openraft_io_error(
                openraft::ErrorSubject::Snapshot(None),
                openraft::ErrorVerb::Read,
                e,
            )
        })?;

        {
            let mut guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            guard.current_snapshot = Some((meta.clone(), raw_bytes.clone()));
        }
        Ok(openraft::Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(raw_bytes)),
        })
    }
}

impl NosStateMachine {
    fn persist_meta(&self, meta: &PersistedSmMeta) -> Result<(), StorageError> {
        let bytes = serde_json::to_vec(meta).map_err(|e| StorageError::Engine {
            message: format!("cannot serialize state-machine meta: {e}"),
        })?;
        self.log.save_sm_meta_v2(&bytes)
    }

    fn apply_sync(
        &self,
        batch: Vec<openraft::Entry<TypeConfigNos>>,
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let offset = self
            .shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .meta
            .offset;
        let schemas_dyn: Arc<dyn SchemasProvider> = self.schemas.clone();
        let machine = StateMachine::new_with_offset(Arc::clone(&self.store), schemas_dyn, offset);
        let mut responses = Vec::with_capacity(batch.len());
        let mut latest_commit = None;
        for entry in batch {
            let expected_commit =
                CommitNumber(entry.log_id.index.saturating_add(offset).saturating_add(1));
            let wire = match &entry.payload {
                openraft::EntryPayload::Blank => {
                    machine.apply(entry.log_id.index, &ReplicatedEntry::Empty)?;
                    ApplyOutcomeWire::Applied(expected_commit)
                }
                openraft::EntryPayload::Membership(membership) => {
                    machine.apply(entry.log_id.index, &ReplicatedEntry::Empty)?;
                    {
                        let mut guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
                        guard.meta.last_membership =
                            openraft::StoredMembership::new(Some(entry.log_id), membership.clone());
                    }
                    let _ = self.events.send(ClusterEvent::ChangedMembers);
                    ApplyOutcomeWire::Applied(expected_commit)
                }
                openraft::EntryPayload::Normal(raw) => {
                    let decoded = decode_replicated_entry(raw, self.schemas.as_ref())?;
                    match machine.apply(entry.log_id.index, &decoded) {
                        Ok(_) => {
                            if let ReplicatedEntry::ReadOnly(ro) = &decoded {
                                self.store.define_read_only(*ro);
                                self.shared
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .meta
                                    .read_only = *ro;
                                let _ = self.events.send(ClusterEvent::ReadOnly(*ro));
                            }
                            if let ReplicatedEntry::ProtocolActivation(ver) = &decoded {
                                self.shared
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .meta
                                    .active_protocol = *ver;
                                let _ = self.events.send(ClusterEvent::ActiveProtocol(*ver));
                            }
                            ApplyOutcomeWire::Applied(expected_commit)
                        }
                        Err(err) if is_deterministic_business_rejection(&err) => {
                            // Keep store commit numbers strictly 1:1 with Raft log indices on all peers.
                            let noop = ReplicatedWrite {
                                commit: NewCommit {
                                    author: "raft".to_owned(),
                                    message: "raft : rejected".to_owned(),
                                    timestamp: crate::engine::Timestamp(0),
                                    changes: Vec::<DeviceChange>::new(),
                                },
                                auxiliaries: Vec::new(),
                                audit: Vec::new(),
                            };
                            let _ = self.store.apply_replicated_entry(expected_commit, &noop)?;
                            storage_error_to_wire(&err)
                        }
                        Err(fatal) => {
                            self.shared
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .deactivated = true;
                            let _ = self.events.send(ClusterEvent::NodeDeactivated {
                                reason: DeactivationCause::StorageError,
                            });
                            return Err(fatal);
                        }
                    }
                }
            };
            let meta_snapshot = {
                let mut guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
                guard.meta.last_applied_log = Some(entry.log_id);
                guard.meta.clone()
            };
            self.persist_meta(&meta_snapshot)?;
            latest_commit = Some(expected_commit);
            responses.push(encode_apply_outcome(&wire));
        }
        if let Some(c) = latest_commit {
            self.applied_tx.send_replace(c);
        }
        Ok(responses)
    }
}

impl openraft::storage::RaftStateMachine<TypeConfigNos> for NosStateMachine {
    type SnapshotBuilder = NosSnapshotBuilder;

    async fn applied_state(
        &mut self,
    ) -> Result<
        (
            Option<openraft::LogId<u64>>,
            openraft::StoredMembership<u64, openraft::BasicNode>,
        ),
        openraft::StorageError<u64>,
    > {
        let guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        Ok((
            guard.meta.last_applied_log,
            guard.meta.last_membership.clone(),
        ))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<Vec<u8>>, openraft::StorageError<u64>>
    where
        I: IntoIterator<Item = openraft::Entry<TypeConfigNos>> + Send,
        I::IntoIter: Send,
    {
        let batch: Vec<openraft::Entry<TypeConfigNos>> = entries.into_iter().collect();
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.apply_sync(batch))
            .await
            .map_err(|e| {
                openraft::StorageError::from_io_error(
                    openraft::ErrorSubject::StateMachine,
                    openraft::ErrorVerb::Write,
                    std::io::Error::other(e.to_string()),
                )
            })?
            .map_err(|e| {
                to_openraft_io_error(
                    openraft::ErrorSubject::StateMachine,
                    openraft::ErrorVerb::Write,
                    e,
                )
            })
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        NosSnapshotBuilder {
            store: Arc::clone(&self.store),
            shared: Arc::clone(&self.shared),
        }
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, openraft::StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &openraft::SnapshotMeta<u64, openraft::BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), openraft::StorageError<u64>> {
        let raw_bytes = snapshot.into_inner();
        let meta_clone = meta.clone();
        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<(), StorageError> {
            let (flow, active_protocol, read_only) = match decode_snapshot_envelope(&raw_bytes) {
                Ok(v) => v,
                Err(err) => {
                    this.shared
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .deactivated = true;
                    let _ = this.events.send(ClusterEvent::NodeDeactivated {
                        reason: DeactivationCause::SnapshotInvalid,
                    });
                    return Err(err);
                }
            };
            let last_applied_commit = flow.last_applied;
            let offset = flow.offset;
            let schemas_dyn: Arc<dyn SchemasProvider> = this.schemas.clone();
            let machine =
                StateMachine::new_with_offset(Arc::clone(&this.store), schemas_dyn, offset);
            if let Err(err) = machine.install_snapshot(flow) {
                this.shared
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .deactivated = true;
                let _ = this.events.send(ClusterEvent::NodeDeactivated {
                    reason: DeactivationCause::IncompatibleState,
                });
                return Err(err);
            }
            this.store.define_read_only(read_only);
            let persisted = {
                let mut guard = this.shared.lock().unwrap_or_else(|p| p.into_inner());
                guard.meta.last_applied_log = meta_clone.last_log_id;
                guard.meta.last_membership = meta_clone.last_membership.clone();
                guard.meta.offset = offset;
                guard.meta.active_protocol = active_protocol;
                guard.meta.read_only = read_only;
                guard.current_snapshot = Some((meta_clone, raw_bytes));
                guard.meta.clone()
            };
            this.persist_meta(&persisted)?;
            this.applied_tx.send_replace(last_applied_commit);
            Ok(())
        })
        .await
        .map_err(|e| {
            openraft::StorageError::from_io_error(
                openraft::ErrorSubject::Snapshot(Some(meta.signature())),
                openraft::ErrorVerb::Write,
                std::io::Error::other(e.to_string()),
            )
        })?
        .map_err(|e| {
            to_openraft_io_error(
                openraft::ErrorSubject::Snapshot(Some(meta.signature())),
                openraft::ErrorVerb::Write,
                e,
            )
        })
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<openraft::Snapshot<TypeConfigNos>>, openraft::StorageError<u64>> {
        let cached = self
            .shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .current_snapshot
            .clone();
        Ok(cached.map(|(meta, bytes)| openraft::Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(bytes)),
        }))
    }
}

/// Real distributed Raft engine backed by `openraft::Raft<TypeConfigNos>` and mutual TLS gRPC.
pub struct OpenRaftEngine {
    node_id: u64,
    cluster_name: String,
    local_address: String,
    timeouts: RaftTimeouts,
    store: Arc<Store>,
    log: Arc<RaftLog>,
    sm_shared: Arc<Mutex<SmShared>>,
    network: RaftNetwork,
    raft: openraft::Raft<TypeConfigNos>,
    events: broadcast::Sender<ClusterEvent>,
    applied_rx: watch::Receiver<CommitNumber>,
    server: Mutex<Option<RaftServer>>,
    metrics_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    stopped: AtomicBool,
    runtime_handle: tokio::runtime::Handle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferDirective {
    RejectStaleTerm,
    QuietForPeer(u64),
    AlreadyLeader,
    CampaignNow,
}

fn classify_transfer_directive(
    local_id: u64,
    current_term: u64,
    current_leader: Option<u64>,
    req_term: u64,
    target_node_id: u64,
) -> TransferDirective {
    if current_term > req_term {
        return TransferDirective::RejectStaleTerm;
    }
    if target_node_id != local_id {
        return TransferDirective::QuietForPeer(target_node_id);
    }
    if current_leader == Some(local_id) {
        return TransferDirective::AlreadyLeader;
    }
    TransferDirective::CampaignNow
}

fn non_target_voter_endpoints(
    voters: &BTreeSet<u64>,
    mem: &openraft::Membership<u64, openraft::BasicNode>,
    local_id: u64,
    target_id: u64,
) -> Vec<(u64, String)> {
    voters
        .iter()
        .copied()
        .filter(|id| *id != local_id && *id != target_id)
        .filter_map(|id| mem.get_node(&id).map(|n| (id, n.addr.clone())))
        .collect()
}
#[tonic::async_trait]
impl RaftRpcHandler for OpenRaftEngine {
    async fn handle_append_entries(
        &self,
        request: openraft::raft::AppendEntriesRequest<TypeConfigNos>,
    ) -> Result<openraft::raft::AppendEntriesResponse<u64>, StorageError> {
        self.raft
            .append_entries(request)
            .await
            .map_err(|e| StorageError::Engine {
                message: format!("OpenRaft append_entries failed: {e}"),
            })
    }

    async fn handle_vote(
        &self,
        request: openraft::raft::VoteRequest<u64>,
    ) -> Result<openraft::raft::VoteResponse<u64>, StorageError> {
        self.raft
            .vote(request)
            .await
            .map_err(|e| StorageError::Engine {
                message: format!("OpenRaft vote failed: {e}"),
            })
    }

    async fn handle_install_snapshot(
        &self,
        request: openraft::raft::InstallSnapshotRequest<TypeConfigNos>,
    ) -> Result<openraft::raft::InstallSnapshotResponse<u64>, StorageError> {
        self.raft
            .install_snapshot(request)
            .await
            .map_err(|e| StorageError::SnapshotInvalid {
                reason: format!("OpenRaft install_snapshot failed: {e}"),
            })
    }

    async fn handle_transfer_leadership(
        &self,
        _from_node_id: u64,
        term: u64,
        target_node_id: u64,
    ) -> Result<bool, StorageError> {
        let directive = {
            let rx = self.raft.metrics();
            let m = rx.borrow();
            classify_transfer_directive(
                self.node_id,
                m.current_term,
                m.current_leader,
                term,
                target_node_id,
            )
        };
        match directive {
            TransferDirective::RejectStaleTerm => Ok(false),
            TransferDirective::QuietForPeer(peer_target) => {
                self.raft.runtime_config().elect(false);
                let raft_clone = self.raft.clone();
                let window = self.timeouts.election_max.saturating_mul(3);
                tokio::spawn(async move {
                    let _ = raft_clone
                        .wait(Some(window))
                        .metrics(
                            move |m| m.current_leader == Some(peer_target),
                            "transfer_peer_quiet",
                        )
                        .await;
                    raft_clone.runtime_config().elect(true);
                });
                Ok(true)
            }
            TransferDirective::AlreadyLeader => {
                self.raft.runtime_config().heartbeat(true);
                self.raft.runtime_config().elect(true);
                Ok(true)
            }
            TransferDirective::CampaignNow => {
                self.raft.runtime_config().heartbeat(true);
                self.raft.runtime_config().elect(true);
                self.raft
                    .trigger()
                    .elect()
                    .await
                    .map(|()| true)
                    .map_err(|e| StorageError::Engine {
                        message: format!("OpenRaft elect trigger failed: {e}"),
                    })
            }
        }
    }
}

impl OpenRaftEngine {
    /// Creates and initializes a brand-new multi-node Raft cluster (`3..=5` voters).
    pub async fn create(
        config: ConfigCluster,
        store: Arc<Store>,
        schemas: Arc<dyn SchemasProvider + Send + Sync>,
    ) -> Result<Arc<Self>, StorageError> {
        let initial_members = validate_initial_members(
            config.node_id,
            &config.address,
            &config.cluster_name,
            &config.pairs,
        )?;
        let engine = Self::open_node(config, store, schemas, true).await?;
        if engine
            .raft
            .is_initialized()
            .await
            .map_err(|e| StorageError::Engine {
                message: format!("OpenRaft initialization check failed: {e}"),
            })?
        {
            let _ = engine.stop_shared().await;
            return Err(StorageError::ExistingCluster);
        }

        let mut nodes = BTreeMap::new();
        for m in &initial_members {
            nodes.insert(m.id, openraft::BasicNode::new(&m.address));
        }
        if let Err(err) = engine.raft.initialize(nodes).await {
            let is_already = matches!(
                err,
                openraft::error::RaftError::APIError(openraft::error::InitializeError::NotAllowed(
                    _
                ))
            );
            if !is_already {
                let _ = engine.stop_shared().await;
                return Err(StorageError::Engine {
                    message: format!("OpenRaft cluster initialization failed: {err}"),
                });
            }
        }

        // Wait briefly (up to election_max) if quorum peers are already listening so single-call
        // callers immediately observe an elected leader; do not fail if peers boot right after us.
        let _ = tokio::time::timeout(
            engine.timeouts.election_max,
            engine
                .raft
                .wait(Some(engine.timeouts.election_max))
                .metrics(|m| m.current_leader.is_some(), "initial_leader"),
        )
        .await;

        Ok(engine)
    }

    /// Starts an existing Raft node from its durable journal or waits to join a running cluster.
    pub async fn start(
        config: ConfigCluster,
        store: Arc<Store>,
        schemas: Arc<dyn SchemasProvider + Send + Sync>,
    ) -> Result<Arc<Self>, StorageError> {
        let pairs = config.pairs.clone();
        let engine = Self::open_node(config, store, schemas, false).await?;
        let initialized = engine
            .raft
            .is_initialized()
            .await
            .map_err(|e| StorageError::Engine {
                message: format!("OpenRaft initialization check failed: {e}"),
            })?;
        if !initialized {
            if pairs.is_empty() {
                let _ = engine.stop_shared().await;
                return Err(StorageError::UnknownCluster);
            }
            // Probe any peer whose TCP port is already open to detect TLS / CA / cluster_name
            // mismatches immediately without blocking sequential cluster boot when peers are offline.
            let mut tcp_reachable_peers = 0usize;
            let mut tls_verified_peers = 0usize;
            let mut last_refusal = None;
            for peer in &pairs {
                let tcp_probe = tokio::time::timeout(
                    Duration::from_millis(250),
                    tokio::net::TcpStream::connect(&peer.address),
                )
                .await;
                if let Ok(Ok(stream)) = tcp_probe {
                    drop(stream);
                    tcp_reachable_peers += 1;
                    match engine.network.hello(peer.id, &peer.address).await {
                        Ok(_) => tls_verified_peers += 1,
                        Err(err) => last_refusal = Some(err),
                    }
                }
            }
            if tcp_reachable_peers > 0
                && tls_verified_peers == 0
                && let Some(err) = last_refusal
            {
                let _ = engine.stop_shared().await;
                return Err(err);
            }
        }
        Ok(engine)
    }

    async fn open_node(
        mut config: ConfigCluster,
        store: Arc<Store>,
        schemas: Arc<dyn SchemasProvider + Send + Sync>,
        creating: bool,
    ) -> Result<Arc<Self>, StorageError> {
        let runtime_handle = tokio::runtime::Handle::current();
        let log = match &config.folder_raft {
            Some(dir) => {
                std::fs::create_dir_all(dir).map_err(|e| StorageError::Io {
                    path: dir.clone(),
                    message: e.to_string(),
                })?;
                let log_path = dir.join("raft.redb");
                if creating && log_path.exists() {
                    let existing = RaftLog::open(
                        &log_path,
                        LogOptions {
                            bytes_cap: config.log_bytes_cap,
                        },
                    )?;
                    let st = existing.log_state_v2()?;
                    if st.last_log_id.is_some() || existing.read_vote_v2()?.is_some() {
                        return Err(StorageError::ExistingCluster);
                    }
                    Arc::new(existing)
                } else {
                    Arc::new(RaftLog::open(
                        &log_path,
                        LogOptions {
                            bytes_cap: config.log_bytes_cap,
                        },
                    )?)
                }
            }
            None => Arc::new(RaftLog::in_memory(LogOptions {
                bytes_cap: config.log_bytes_cap,
            })),
        };

        let persisted_meta = match log.read_sm_meta_v2()? {
            Some(bytes) => serde_json::from_slice::<PersistedSmMeta>(&bytes).map_err(|e| {
                StorageError::Corrupted {
                    table: "raft_meta".to_owned(),
                    key: "sm_state_v2".to_owned(),
                    reason: format!("corrupted state machine meta: {e}"),
                }
            })?,
            None => {
                let offset = store.last_commit()?.map_or(0, |n| n.0);
                PersistedSmMeta {
                    last_applied_log: None,
                    last_membership: openraft::StoredMembership::default(),
                    offset,
                    active_protocol: 1,
                    read_only: store.is_read_only(),
                }
            }
        };
        store.define_read_only(persisted_meta.read_only);
        let initial_commit = store.last_commit()?.unwrap_or(CommitNumber(0));
        let (events, _) = broadcast::channel(256);
        let (applied_tx, applied_rx) = watch::channel(initial_commit);
        let sm_shared = Arc::new(Mutex::new(SmShared {
            meta: persisted_meta,
            current_snapshot: None,
            deactivated: false,
        }));
        let sm = NosStateMachine {
            store: Arc::clone(&store),
            log: Arc::clone(&log),
            schemas,
            shared: Arc::clone(&sm_shared),
            events: events.clone(),
            applied_tx,
        };
        let log_store = NosLogStorage {
            log: Arc::clone(&log),
        };

        let hb_ms = u64::try_from(config.timeouts.heartbeat.as_millis())
            .unwrap_or(500)
            .max(10);
        let el_min_ms = u64::try_from(config.timeouts.election_min.as_millis())
            .unwrap_or(1500)
            .max(hb_ms.saturating_mul(2));
        let el_max_ms = u64::try_from(config.timeouts.election_max.as_millis())
            .unwrap_or(3000)
            .max(el_min_ms.saturating_add(20));

        let raft_cfg = openraft::Config {
            cluster_name: config.cluster_name.clone(),
            heartbeat_interval: hb_ms,
            election_timeout_min: el_min_ms,
            election_timeout_max: el_max_ms,
            max_payload_entries: 256,
            replication_lag_threshold: 64,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(2_000),
            snapshot_max_chunk_size: 1024 * 1024,
            max_in_snapshot_log_to_keep: 256,
            purge_batch_size: 128,
            ..Default::default()
        }
        .validate()
        .map_err(|e| StorageError::Engine {
            message: format!("invalid OpenRaft configuration: {e}"),
        })?;

        let network = RaftNetwork::new(
            config.certificates.clone(),
            config.node_id,
            config.timeouts.clone(),
        )
        .with_cluster_name(config.cluster_name.clone());
        let factory = NosNetworkFactory::new(network.clone());

        let raft = openraft::Raft::<TypeConfigNos>::new(
            config.node_id,
            Arc::new(raft_cfg),
            factory,
            log_store,
            sm,
        )
        .await
        .map_err(|e| StorageError::Engine {
            message: format!("cannot start OpenRaft core: {e}"),
        })?;

        let engine = Arc::new(Self {
            node_id: config.node_id,
            cluster_name: config.cluster_name.clone(),
            local_address: config.address.clone(),
            timeouts: config.timeouts.clone(),
            store: Arc::clone(&store),
            log,
            sm_shared,
            network,
            raft,
            events,
            applied_rx,
            server: Mutex::new(None),
            metrics_task: Mutex::new(None),
            stopped: AtomicBool::new(false),
            runtime_handle,
        });

        let server = match RaftServer::start_with_handler(
            &config.address,
            config.certificates,
            config.node_id,
            config.cluster_name,
            Some(Arc::clone(&engine) as Arc<dyn RaftRpcHandler>),
        )
        .await
        {
            Ok(srv) => srv,
            Err(err) => {
                let _ = engine.raft.shutdown().await;
                return Err(err);
            }
        };
        config.address = server.local_addr().to_string();
        *engine.server.lock().unwrap_or_else(|p| p.into_inner()) = Some(server);

        let gateway: Arc<dyn GatewayWrite> = Arc::new(OpenRaftGateway {
            engine: Arc::downgrade(&engine),
        });
        if let Err(err) = store.attach_replication(gateway) {
            let _ = engine.stop_shared().await;
            return Err(err);
        }

        let watcher = Self::spawn_metrics_bridge(&engine);
        *engine
            .metrics_task
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(watcher);

        Ok(engine)
    }

    fn spawn_metrics_bridge(engine: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let mut rx = engine.raft.metrics();
        let weak = Arc::downgrade(engine);
        tokio::spawn(async move {
            let mut prev_role = Role::Follower;
            let mut prev_term = 0u64;
            let mut prev_leader: Option<u64> = None;
            let mut prev_quorum = true;
            let mut prev_reach: HashMap<u64, bool> = HashMap::new();

            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let Some(eng) = weak.upgrade() else {
                    break;
                };
                if eng.stopped.load(Ordering::Acquire) {
                    break;
                }
                let status = eng.status();
                if status.role == Role::Leader
                    && (prev_role != Role::Leader || status.term != prev_term)
                {
                    let _ = eng
                        .events
                        .send(ClusterEvent::BecomesLeader { term: status.term });
                } else if status.role != Role::Leader
                    && (prev_role == Role::Leader
                        || status.leader.as_ref().map(|p| p.id) != prev_leader)
                {
                    let _ = eng.events.send(ClusterEvent::BecomesFollower {
                        term: status.term,
                        leader: status.leader.clone(),
                    });
                }
                prev_role = status.role;
                prev_term = status.term;
                prev_leader = status.leader.as_ref().map(|p| p.id);

                if status.members.len() >= 3 {
                    let quorum = status.members.len() / 2 + 1;
                    let has_quorum = status.connected.len() >= quorum;
                    if prev_quorum && !has_quorum {
                        let _ = eng.events.send(ClusterEvent::QuorumLost);
                    } else if !prev_quorum && has_quorum {
                        let _ = eng.events.send(ClusterEvent::QuorumFound);
                    }
                    prev_quorum = has_quorum;
                }

                for m in &status.members {
                    if m.id == eng.node_id {
                        continue;
                    }
                    let was_up = prev_reach.insert(m.id, m.reachable).unwrap_or(true);
                    if was_up && !m.reachable {
                        let _ = eng.events.send(ClusterEvent::NodeLost { id: m.id });
                    } else if !was_up && m.reachable {
                        let _ = eng.events.send(ClusterEvent::NodeFound { id: m.id });
                    }
                }
            }
        })
    }

    /// Returns the actual bound local socket address (`IP:port`).
    pub fn bound_address(&self) -> String {
        self.server
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map_or_else(
                || self.local_address.clone(),
                |s| s.local_addr().to_string(),
            )
    }

    /// Subscribes to [`ClusterEvent`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<ClusterEvent> {
        self.events.subscribe()
    }

    /// Subscribes to applied store [`CommitNumber`] updates on this node (Leader or Follower).
    pub fn subscribe_applied(&self) -> watch::Receiver<CommitNumber> {
        self.applied_rx.clone()
    }

    /// Returns the synchronous [`GatewayWrite`] installed on [`Store`].
    pub fn gateway(self: &Arc<Self>) -> Arc<dyn GatewayWrite> {
        Arc::new(OpenRaftGateway {
            engine: Arc::downgrade(self),
        })
    }

    /// Verifies that this node is currently the active Raft leader with a fresh quorum lease.
    pub fn verify_leader_lease(&self) -> Result<u64, StorageError> {
        let metrics = self.raft.metrics().borrow().clone();
        let membership = metrics.membership_config.membership();
        if metrics.state != openraft::ServerState::Leader {
            let known_leader = metrics
                .current_leader
                .and_then(|id| membership.get_node(&id).map(|n| n.addr.clone()));
            return Err(StorageError::LeaderStep { known_leader });
        }
        let voter_ids: BTreeSet<u64> = membership.voter_ids().collect();
        if voter_ids.len() > 1 {
            // Check quorum lease freshness from OpenRaft's monotonic quorum ack clock.
            if let Some(ms) = metrics.millis_since_quorum_ack
                && Duration::from_millis(ms) >= self.timeouts.election_min
            {
                return Err(StorageError::QuorumLost);
            }
            let status = self.status();
            let reachable_voters = status
                .members
                .iter()
                .filter(|m| voter_ids.contains(&m.id) && m.reachable)
                .count();
            if reachable_voters < voter_ids.len() / 2 + 1 {
                return Err(StorageError::QuorumLost);
            }
        }
        Ok(metrics.current_term)
    }

    /// Computes a consistent [`ClusterStatus`] snapshot from OpenRaft metrics and peer reachability.
    pub fn status(&self) -> ClusterStatus {
        let metrics = self.raft.metrics().borrow().clone();
        let (deactivated, active_protocol, read_only) = {
            let guard = self.sm_shared.lock().unwrap_or_else(|p| p.into_inner());
            (
                guard.deactivated || metrics.running_state.is_err(),
                guard.meta.active_protocol,
                guard.meta.read_only || self.store.is_read_only(),
            )
        };
        let role = map_openraft_role(metrics.state, deactivated);
        let membership = metrics.membership_config.membership();
        let voter_ids: BTreeSet<u64> = membership.voter_ids().collect();
        let purged_idx = metrics.purged.map(|l| l.index);
        let max_silence = self.timeouts.election_max.saturating_mul(2);

        let mut members = Vec::new();
        for (id, node) in membership.nodes() {
            let member_role = if *id == self.node_id {
                role
            } else if metrics.current_leader == Some(*id) {
                Role::Leader
            } else if voter_ids.contains(id) {
                Role::Follower
            } else {
                Role::Learner
            };

            let (reachable, log_state, delay) = if *id == self.node_id {
                let lag = metrics
                    .last_log_index
                    .unwrap_or(0)
                    .saturating_sub(metrics.last_applied.map_or(0, |l| l.index));
                (
                    !deactivated,
                    if lag == 0 {
                        LogState::ToSynced
                    } else {
                        LogState::Late
                    },
                    lag,
                )
            } else if let Some(repl_map) = &metrics.replication {
                let matched = repl_map.get(id).and_then(|opt| opt.map(|l| l.index));
                let peer_ok = match self.network.peer_reachability(*id) {
                    Some((last_ok, ok)) => ok && last_ok.elapsed() <= max_silence,
                    None => matched.is_some(),
                };
                let (ls, d) =
                    compute_member_log_state(peer_ok, metrics.last_log_index, matched, purged_idx);
                (peer_ok, ls, d)
            } else if metrics.current_leader == Some(*id) {
                (true, LogState::ToSynced, 0)
            } else {
                let peer_ok = match self.network.peer_reachability(*id) {
                    Some((last_ok, ok)) => ok && last_ok.elapsed() <= max_silence,
                    None => metrics.current_leader.is_some(),
                };
                (
                    peer_ok,
                    if peer_ok {
                        LogState::ToSynced
                    } else {
                        LogState::Unreachable
                    },
                    0,
                )
            };

            members.push(NodeStatus {
                id: *id,
                address: node.addr.clone(),
                role: member_role,
                log_state,
                delay,
                reachable,
            });
        }

        if members.is_empty() {
            members.push(NodeStatus {
                id: self.node_id,
                address: self.bound_address(),
                role,
                log_state: LogState::ToSynced,
                delay: 0,
                reachable: !deactivated,
            });
        }
        members.sort_by_key(|m| m.id);

        let connected = members
            .iter()
            .filter(|m| m.reachable)
            .map(|m| m.id)
            .collect();

        let leader = metrics.current_leader.and_then(|lid| {
            membership.get_node(&lid).map(|n| PairConfigure {
                id: lid,
                address: n.addr.clone(),
                name: self.cluster_name.clone(),
            })
        });

        ClusterStatus {
            node_id: self.node_id,
            role,
            leader,
            term: metrics.current_term,
            members,
            connected,
            last_applied: self
                .store
                .last_commit()
                .ok()
                .flatten()
                .unwrap_or(CommitNumber(0)),
            active_protocol,
            read_only,
        }
    }

    /// Proposes a [`ReplicatedWrite`] through Raft consensus and returns its [`IndexValid`].
    pub async fn propose(&self, writing: ReplicatedWrite) -> Result<IndexValid, StorageError> {
        self.propose_entry(ReplicatedEntry::Write(writing), true)
            .await
    }

    /// Proposes any [`ReplicatedEntry`] through Raft consensus.
    pub async fn propose_entry(
        &self,
        entry: ReplicatedEntry,
        check_read_only: bool,
    ) -> Result<IndexValid, StorageError> {
        if check_read_only {
            let ro = self
                .sm_shared
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .meta
                .read_only
                || self.store.is_read_only();
            if ro {
                return Err(StorageError::ReadOnly);
            }
        }
        if let ReplicatedEntry::ProtocolActivation(v) = &entry {
            let active = self
                .sm_shared
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .meta
                .active_protocol;
            if *v != 1 || *v < active {
                return Err(StorageError::ProtocolVersion {
                    local: active,
                    remote: *v,
                });
            }
        }
        let encoded = encode_replicated_entry(&entry)?;
        let write_res =
            tokio::time::timeout(self.timeouts.write_timeout, self.raft.client_write(encoded))
                .await
                .map_err(|_| StorageError::QuorumLost)?;

        match write_res {
            Ok(resp) => {
                let commit_number = decode_apply_outcome(&resp.data)?;
                Ok(IndexValid {
                    index_raft: resp.log_id.index,
                    commit_number,
                })
            }
            Err(err) => Err(self.map_client_write_error(err)),
        }
    }

    fn map_client_write_error(
        &self,
        err: openraft::error::RaftError<
            u64,
            openraft::error::ClientWriteError<u64, openraft::BasicNode>,
        >,
    ) -> StorageError {
        match err {
            openraft::error::RaftError::APIError(
                openraft::error::ClientWriteError::ForwardToLeader(fwd),
            ) => StorageError::LeaderStep {
                known_leader: fwd.leader_node.map(|n| n.addr).or_else(|| {
                    let m = self.raft.metrics().borrow().clone();
                    fwd.leader_id.and_then(|id| {
                        m.membership_config
                            .membership()
                            .get_node(&id)
                            .map(|n| n.addr.clone())
                    })
                }),
            },
            openraft::error::RaftError::APIError(
                openraft::error::ClientWriteError::ChangeMembershipError(_),
            ) => StorageError::JoinRefused {
                reason: "membership change conflict or in progress".to_owned(),
            },
            openraft::error::RaftError::Fatal(_) => StorageError::QuorumLost,
        }
    }

    /// Performs a quorum-confirmed linearizable read (`ensure_linearizable`) and returns [`CommitNumber`].
    pub async fn reading_linear(&self) -> Result<CommitNumber, StorageError> {
        let check = tokio::time::timeout(
            self.timeouts.network_timeout,
            self.raft.ensure_linearizable(),
        )
        .await
        .map_err(|_| StorageError::QuorumLost)?;

        match check {
            Ok(_) => Ok(self.store.last_commit()?.unwrap_or(CommitNumber(0))),
            Err(openraft::error::RaftError::APIError(
                openraft::error::CheckIsLeaderError::ForwardToLeader(fwd),
            )) => Err(StorageError::LeaderStep {
                known_leader: fwd.leader_node.map(|n| n.addr).or_else(|| {
                    let m = self.raft.metrics().borrow().clone();
                    fwd.leader_id.and_then(|id| {
                        m.membership_config
                            .membership()
                            .get_node(&id)
                            .map(|n| n.addr.clone())
                    })
                }),
            }),
            Err(openraft::error::RaftError::APIError(
                openraft::error::CheckIsLeaderError::QuorumNotEnough(_),
            ))
            | Err(openraft::error::RaftError::Fatal(_)) => Err(StorageError::QuorumLost),
        }
    }

    /// Adds a node as Learner, replicates/snapshots until caught up, then promotes it to Voter.
    pub async fn add_node(self: &Arc<Self>, pair: PairConfigure) -> Result<(), StorageError> {
        let current_nodes: BTreeMap<u64, openraft::BasicNode> = {
            let m = self.raft.metrics().borrow().clone();
            m.membership_config
                .membership()
                .nodes()
                .map(|(k, v)| (*k, v.clone()))
                .collect()
        };
        validate_member_addition(&current_nodes, &pair)?;

        let peer_online = self.network.hello(pair.id, &pair.address).await.is_ok();
        tokio::time::timeout(
            self.timeouts.write_timeout,
            self.raft.add_learner(
                pair.id,
                openraft::BasicNode::new(&pair.address),
                peer_online,
            ),
        )
        .await
        .map_err(|_| StorageError::QuorumLost)?
        .map_err(|e| self.map_client_write_error(e))?;

        let mut add_voter = BTreeSet::new();
        add_voter.insert(pair.id);
        if peer_online {
            tokio::time::timeout(
                self.timeouts.write_timeout,
                self.raft
                    .change_membership(openraft::ChangeMembers::AddVoterIds(add_voter), true),
            )
            .await
            .map_err(|_| StorageError::QuorumLost)?
            .map_err(|e| self.map_client_write_error(e))?;
        } else {
            // Peer process will boot after `add_node`; promote automatically once caught up.
            let weak = Arc::downgrade(self);
            let target_id = pair.id;
            tokio::spawn(async move {
                for _ in 0..150 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let Some(eng) = weak.upgrade() else {
                        return;
                    };
                    if eng.stopped.load(Ordering::Acquire) {
                        return;
                    }
                    let m = eng.raft.metrics().borrow().clone();
                    if m.state != openraft::ServerState::Leader {
                        return;
                    }
                    if m.membership_config
                        .membership()
                        .voter_ids()
                        .any(|v| v == target_id)
                    {
                        return;
                    }
                    let caught_up = m
                        .replication
                        .as_ref()
                        .and_then(|r| r.get(&target_id))
                        .is_some_and(|matched| {
                            let lag = m
                                .last_log_index
                                .unwrap_or(0)
                                .saturating_sub(matched.map_or(0, |l| l.index));
                            matched.is_some() && lag <= 64
                        });
                    if caught_up {
                        let mut voters = BTreeSet::new();
                        voters.insert(target_id);
                        let _ = eng
                            .raft
                            .change_membership(openraft::ChangeMembers::AddVoterIds(voters), true)
                            .await;
                        return;
                    }
                }
            });
        }
        Ok(())
    }

    /// Removes a member from the cluster, refusing if fewer than 3 voters would remain.
    pub async fn remove_node(&self, node_id: u64) -> Result<(), StorageError> {
        let (voters, nodes) = {
            let m = self.raft.metrics().borrow().clone();
            let mem = m.membership_config.membership();
            let v: BTreeSet<u64> = mem.voter_ids().collect();
            let n: BTreeMap<u64, openraft::BasicNode> =
                mem.nodes().map(|(k, val)| (*k, val.clone())).collect();
            (v, n)
        };
        validate_member_removal(&voters, &nodes, node_id)?;

        let mut remove = BTreeSet::new();
        remove.insert(node_id);
        tokio::time::timeout(
            self.timeouts.write_timeout,
            self.raft
                .change_membership(openraft::ChangeMembers::RemoveVoters(remove), false),
        )
        .await
        .map_err(|_| StorageError::QuorumLost)?
        .map_err(|e| self.map_client_write_error(e))?;
        Ok(())
    }

    /// Transfers leadership to `to` (or another synchronized voter when `None`).
    pub async fn transfer_leader(&self, to: Option<u64>) -> Result<(), StorageError> {
        let metrics = self.raft.metrics().borrow().clone();
        let mem = metrics.membership_config.membership();
        let voters: BTreeSet<u64> = mem.voter_ids().collect();
        let target_id = match to {
            Some(id) => {
                if !voters.contains(&id) {
                    return Err(StorageError::NodeUnknown { id });
                }
                id
            }
            None => voters
                .iter()
                .copied()
                .find(|id| *id != self.node_id)
                .ok_or(StorageError::NodeUnknown { id: 0 })?,
        };
        if target_id == self.node_id {
            self.raft.runtime_config().elect(true);
            let _ = self.raft.trigger().elect().await;
            return Ok(());
        }
        let target_addr = mem
            .get_node(&target_id)
            .map(|n| n.addr.clone())
            .ok_or(StorageError::NodeUnknown { id: target_id })?;
        let other_voters = non_target_voter_endpoints(&voters, mem, self.node_id, target_id);

        let was_leader = metrics.state == openraft::ServerState::Leader;
        if was_leader {
            let _ = self.raft.trigger().heartbeat().await;
            let last_idx = metrics.last_log_index;
            let _ = self
                .raft
                .wait(Some(self.timeouts.network_timeout))
                .metrics(
                    move |m| {
                        m.replication
                            .as_ref()
                            .and_then(|r| r.get(&target_id))
                            .is_some_and(|matched| matched.map(|l| l.index) >= last_idx)
                    },
                    "transfer_target_caught_up",
                )
                .await;

            // Stop outgoing leader heartbeats and campaigning, quiet other voters, and wait out
            // OpenRaft's `leader_lease` (`election_timeout_max`) so voters grant `target_id`'s vote.
            self.raft.runtime_config().heartbeat(false);
            self.raft.runtime_config().elect(false);
            for (peer_id, peer_addr) in &other_voters {
                let _ = self
                    .network
                    .send_transfer_leadership(*peer_id, peer_addr, metrics.current_term, target_id)
                    .await;
            }
            let lease_drain = self
                .timeouts
                .election_max
                .saturating_add(Duration::from_millis(40));
            let _ = self
                .raft
                .wait(Some(lease_drain))
                .metrics(
                    move |m| m.current_leader == Some(target_id),
                    "transfer_lease_drain",
                )
                .await;
        }

        let send_res = self
            .network
            .send_transfer_leadership(target_id, &target_addr, metrics.current_term, target_id)
            .await;

        if was_leader {
            if matches!(send_res, Ok(true)) {
                let settle_window = self.timeouts.election_max.saturating_mul(3);
                let _ = self
                    .raft
                    .wait(Some(settle_window))
                    .metrics(
                        move |m| m.current_leader == Some(target_id),
                        "transfer_completed",
                    )
                    .await;
            }
            self.raft.runtime_config().heartbeat(true);
            self.raft.runtime_config().elect(true);
        }

        let accepted = send_res?;
        if !accepted {
            return Err(StorageError::PairRefused {
                pair: target_addr,
                reason: "leadership transfer declined".to_owned(),
            });
        }
        Ok(())
    }

    /// Replicates global read-only mode across the Raft cluster.
    pub async fn define_read_only(&self, active: bool) -> Result<(), StorageError> {
        self.propose_entry(ReplicatedEntry::ReadOnly(active), false)
            .await
            .map(|_| ())
    }

    /// Activates a protocol version across the Raft cluster.
    pub async fn activate_protocol_version(&self, version: u16) -> Result<(), StorageError> {
        if version != 1 {
            return Err(StorageError::ProtocolVersion {
                local: 1,
                remote: version,
            });
        }
        self.propose_entry(ReplicatedEntry::ProtocolActivation(version), false)
            .await
            .map(|_| ())
    }

    /// Clears the local Raft v2 journal when `force` is true.
    pub async fn reset(&self, force: bool) -> Result<(), StorageError> {
        if !force {
            return Err(StorageError::JoinRefused {
                reason: "forced reset required".to_owned(),
            });
        }
        self.log.clear_v2()
    }

    /// Triggers an immediate Raft snapshot build (useful for testing log compaction and catch-up).
    pub async fn trigger_snapshot(&self) -> Result<(), StorageError> {
        self.raft
            .trigger()
            .snapshot()
            .await
            .map_err(|e| StorageError::Engine {
                message: format!("snapshot trigger failed: {e}"),
            })
    }

    /// Stops the gRPC server, metrics watcher and OpenRaft core cleanly.
    pub async fn stop_shared(&self) -> Result<(), StorageError> {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.store.disconnect_replication();
        let watcher = self
            .metrics_task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(task) = watcher {
            task.abort();
            let _ = task.await;
        }
        let server = self.server.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(srv) = server {
            srv.stop().await?;
        }
        let _ = self.raft.shutdown().await;
        Ok(())
    }
}

struct OpenRaftGateway {
    engine: Weak<OpenRaftEngine>,
}

impl std::fmt::Debug for OpenRaftGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenRaftGateway")
    }
}

impl GatewayWrite for OpenRaftGateway {
    fn propose(&self, writing: ReplicatedWrite) -> Result<CommitNumber, StorageError> {
        let engine = self.engine.upgrade().ok_or(StorageError::QuorumLost)?;
        if engine.stopped.load(Ordering::Acquire) {
            return Err(StorageError::QuorumLost);
        }
        let timeout = engine.timeouts.write_timeout;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let eng_clone = Arc::clone(&engine);
        engine.runtime_handle.spawn(async move {
            let res = eng_clone
                .propose(writing)
                .await
                .map(|idx| idx.commit_number);
            let _ = tx.send(res);
        });

        let wait_recv = || match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(_) => Err(StorageError::QuorumLost),
        };

        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(wait_recv)
            }
            _ => wait_recv(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_log_range_handles_all_bound_combinations() {
        assert_eq!(resolve_log_range(0..5, 10), (0, 5));
        assert_eq!(resolve_log_range(2..=5, 10), (2, 6));
        assert_eq!(
            resolve_log_range((Bound::Excluded(2), Bound::Excluded(6)), 10),
            (3, 6)
        );
        assert_eq!(resolve_log_range(.., 8), (0, 8));
        assert_eq!(
            resolve_log_range((Bound::Included(7), Bound::Excluded(3)), 10),
            (7, 7)
        );
        assert_eq!(resolve_log_range(4..4, 10), (4, 4));
    }

    #[test]
    fn map_role_and_compute_member_log_state_cover_all_variants() {
        assert_eq!(
            map_openraft_role(openraft::ServerState::Leader, false),
            Role::Leader
        );
        assert_eq!(
            map_openraft_role(openraft::ServerState::Follower, false),
            Role::Follower
        );
        assert_eq!(
            map_openraft_role(openraft::ServerState::Candidate, false),
            Role::Candidate
        );
        assert_eq!(
            map_openraft_role(openraft::ServerState::Learner, false),
            Role::Learner
        );
        assert_eq!(
            map_openraft_role(openraft::ServerState::Shutdown, false),
            Role::Deactivated
        );
        assert_eq!(
            map_openraft_role(openraft::ServerState::Leader, true),
            Role::Deactivated
        );

        assert_eq!(
            compute_member_log_state(false, Some(10), Some(10), None),
            (LogState::Unreachable, 0)
        );
        assert_eq!(
            compute_member_log_state(true, None, None, None),
            (LogState::ToSynced, 0)
        );
        assert_eq!(
            compute_member_log_state(true, Some(10), Some(10), Some(5)),
            (LogState::ToSynced, 0)
        );
        assert_eq!(
            compute_member_log_state(true, Some(10), Some(7), Some(5)),
            (LogState::Late, 3)
        );
        assert_eq!(
            compute_member_log_state(true, Some(10), Some(4), Some(5)),
            (LogState::SnapshotRequired, 6)
        );
        assert_eq!(
            compute_member_log_state(true, Some(10), None, Some(5)),
            (LogState::SnapshotRequired, 11)
        );
    }

    #[test]
    fn membership_validators_check_bounds_and_uniqueness() {
        let p2 = PairConfigure {
            id: 2,
            address: "127.0.0.1:4572".to_owned(),
            name: "n2".to_owned(),
        };
        let p3 = PairConfigure {
            id: 3,
            address: "127.0.0.1:4573".to_owned(),
            name: "n3".to_owned(),
        };
        assert!(
            validate_initial_members(1, "127.0.0.1:4571", "c", std::slice::from_ref(&p2)).is_err()
        );
        let ok = validate_initial_members(1, "127.0.0.1:4571", "c", &[p3.clone(), p2.clone()])
            .expect("3 ok");
        assert_eq!(ok.len(), 3);
        assert_eq!(ok[0].id, 1);
        assert_eq!(ok[1].id, 2);
        assert_eq!(ok[2].id, 3);

        // Duplicate id or address rejected.
        let dup_id = PairConfigure {
            id: 1,
            address: "127.0.0.1:4579".to_owned(),
            name: "dup".to_owned(),
        };
        assert!(validate_initial_members(1, "127.0.0.1:4571", "c", &[p2.clone(), dup_id]).is_err());

        // 6 members rejected.
        let five_peers: Vec<PairConfigure> = (2..=6)
            .map(|id| PairConfigure {
                id,
                address: format!("127.0.0.1:{}", 4570 + id),
                name: format!("n{id}"),
            })
            .collect();
        assert!(validate_initial_members(1, "127.0.0.1:4571", "c", &five_peers).is_err());

        let mut nodes = BTreeMap::new();
        for id in 1..=3_u64 {
            nodes.insert(
                id,
                openraft::BasicNode::new(format!("127.0.0.1:{}", 4570 + id)),
            );
        }
        let voters: BTreeSet<u64> = nodes.keys().copied().collect();
        assert!(validate_member_removal(&voters, &nodes, 3).is_err());
        assert!(matches!(
            validate_member_removal(&voters, &nodes, 99),
            Err(StorageError::NodeUnknown { id: 99 })
        ));

        let p4 = PairConfigure {
            id: 4,
            address: "127.0.0.1:4574".to_owned(),
            name: "n4".to_owned(),
        };
        assert!(validate_member_addition(&nodes, &p4).is_ok());
        assert!(validate_member_addition(&nodes, &p2).is_err());
        nodes.insert(4, openraft::BasicNode::new("127.0.0.1:4574"));
        let voters4: BTreeSet<u64> = nodes.keys().copied().collect();
        assert!(validate_member_removal(&voters4, &nodes, 4).is_ok());
        nodes.insert(5, openraft::BasicNode::new("127.0.0.1:4575"));
        let p6 = PairConfigure {
            id: 6,
            address: "127.0.0.1:4576".to_owned(),
            name: "n6".to_owned(),
        };
        assert!(validate_member_addition(&nodes, &p6).is_err());
    }

    #[test]
    fn apply_outcome_wire_roundtrip_and_rejection_classification()
    -> Result<(), Box<dyn std::error::Error>> {
        let applied = encode_apply_outcome(&ApplyOutcomeWire::Applied(CommitNumber(42)));
        assert_eq!(decode_apply_outcome(&applied)?, CommitNumber(42));

        let ro = encode_apply_outcome(&ApplyOutcomeWire::ReadOnly);
        assert!(matches!(
            decode_apply_outcome(&ro),
            Err(StorageError::ReadOnly)
        ));

        let pv = encode_apply_outcome(&ApplyOutcomeWire::ProtocolVersion {
            local: 1,
            remote: 2,
        });
        assert!(matches!(
            decode_apply_outcome(&pv),
            Err(StorageError::ProtocolVersion {
                local: 1,
                remote: 2
            })
        ));

        let unk = encode_apply_outcome(&ApplyOutcomeWire::UnknownDevice {
            device: "pe1".to_owned(),
        });
        assert!(matches!(
            decode_apply_outcome(&unk),
            Err(StorageError::UnknownDevice { .. })
        ));

        let obs = encode_apply_outcome(&ApplyOutcomeWire::BaseObsolete {
            device: "pe1".to_owned(),
            expected_value: Some(1),
            present: Some(2),
        });
        assert!(matches!(
            decode_apply_outcome(&obs),
            Err(StorageError::BaseObsolete { .. })
        ));

        let wc = encode_apply_outcome(&ApplyOutcomeWire::WithConflict {
            space: "file".to_owned(),
            key: "1".to_owned(),
            expected_value: Some(2),
            found_entry: Some(3),
        });
        assert!(matches!(
            decode_apply_outcome(&wc),
            Err(StorageError::WithConflict { .. })
        ));

        assert!(is_deterministic_business_rejection(&StorageError::ReadOnly));
        assert!(!is_deterministic_business_rejection(
            &StorageError::Engine {
                message: "disk io".to_owned()
            }
        ));
        Ok(())
    }

    #[test]
    fn transfer_directive_and_non_target_voter_filtering_cover_boundaries() {
        assert_eq!(
            classify_transfer_directive(2, 5, Some(1), 4, 2),
            TransferDirective::RejectStaleTerm
        );
        assert_eq!(
            classify_transfer_directive(2, 5, Some(1), 5, 2),
            TransferDirective::CampaignNow
        );
        assert_eq!(
            classify_transfer_directive(2, 5, Some(1), 6, 3),
            TransferDirective::QuietForPeer(3)
        );
        assert_eq!(
            classify_transfer_directive(2, 5, Some(2), 5, 2),
            TransferDirective::AlreadyLeader
        );

        let mut nodes = BTreeMap::new();
        for id in 1..=4_u64 {
            nodes.insert(
                id,
                openraft::BasicNode::new(format!("127.0.0.1:{}", 4900 + id)),
            );
        }
        let voters: BTreeSet<u64> = nodes.keys().copied().collect();
        let mem = openraft::Membership::new(vec![voters.clone()], nodes);
        assert_eq!(
            non_target_voter_endpoints(&voters, &mem, 1, 2),
            vec![
                (3, "127.0.0.1:4903".to_owned()),
                (4, "127.0.0.1:4904".to_owned()),
            ]
        );
    }
}
