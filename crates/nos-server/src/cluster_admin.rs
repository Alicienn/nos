//! Cluster administration bridge: J8 CLI (`ClusterEngine` / `CommitQueueEngine`), `nos-cluster`
//! YANG operational projection and RPCs, live Prometheus metrics watcher, and `AlarmTable` sink.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use nos_connect::notifications::DateTime;
use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, NodeOperation, OperationTree, decoder_operation_json,
};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_devices::alarms::{
    AlarmKey, AlarmSeverity, AlarmSignal, AlarmTable, AlarmType, ManagedObject,
};
use nos_north::commands::{
    CliQueueOptions, ClusterEngine, CommitQueueEngine, ElementDetail, QueueFilter, SummaryState,
    UpdateSummary, separate_globals_j2,
};
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_store::engine::{DeviceId, Store};
use nos_store::errors::StorageError;
use nos_store::replication::{ClusterEvent, ClusterStatus, LogState, PairConfigure, Role};
use nos_txn::commit_queue::{
    AlarmQueue, AlarmQueueSignal, CommitQueue, Deposition, IdElement, ItemSummary, Mode,
    QueueSettings, TerminatedItem, WaitResult,
};
use nos_yang::context::YangContext;

use crate::cluster::{ClusterAlarmSignal, ClusterError, ClusterNode, QUORUM_ALARM_LOST};
use crate::observability;

/// Bridges Raft cluster alarms (`quorum-lost`, `node-lost`, `replication-lag`, `node-deactivated`)
/// into the server's persistent J7 [`AlarmTable`].
pub struct ClusterServerAlarms {
    table: Arc<AlarmTable>,
}

impl ClusterServerAlarms {
    /// Creates a cluster alarm sink writing to `table`.
    pub fn new(table: Arc<AlarmTable>) -> Self {
        Self { table }
    }

    fn alarm_key(alarm_type: &'static str, node: Option<u64>) -> Result<AlarmKey, StorageError> {
        let managed = node.map_or_else(|| "cluster".to_owned(), |id| format!("node-{id}"));
        Ok(AlarmKey {
            device: DeviceId::new("nos-cluster")?,
            managed_object: ManagedObject::Text(managed),
            alarm_type: AlarmType::Other(alarm_type.to_owned()),
            specific_problem: String::new(),
        })
    }
}

impl ClusterAlarmSignal for ClusterServerAlarms {
    fn raise(&self, alarm_type: &'static str, node: Option<u64>, text: &str) {
        tracing::warn!(alarm = alarm_type, node, "cluster alarm raised");
        let Ok(key) = Self::alarm_key(alarm_type, node) else {
            return;
        };
        let severity = if alarm_type == QUORUM_ALARM_LOST {
            AlarmSeverity::Critical
        } else {
            AlarmSeverity::Major
        };
        let message = if text.is_empty() {
            format!("cluster alarm {alarm_type}")
        } else {
            text.to_owned()
        };
        if let Err(error) = self.table.raise(AlarmSignal {
            key,
            severity,
            text: message,
            event_time: DateTime::now(),
        }) {
            tracing::warn!(alarm = alarm_type, %error, "cannot record cluster alarm in AlarmTable");
        }
    }

    fn erase(&self, alarm_type: &'static str, node: Option<u64>) {
        tracing::info!(alarm = alarm_type, node, "cluster alarm cleared");
        let Ok(key) = Self::alarm_key(alarm_type, node) else {
            return;
        };
        if let Err(error) = self
            .table
            .erase(&key, DateTime::now(), "cluster condition cleared")
        {
            tracing::warn!(alarm = alarm_type, %error, "cannot clear cluster alarm in AlarmTable");
        }
    }
}

/// Spawns a background task that continuously synchronizes Prometheus cluster metrics
/// (`nos_cluster_role`, `nos_cluster_term`, `nos_cluster_peers_up`, `nos_cluster_quorum`,
/// `nos_cluster_lag_entries`, `nos_cluster_replication_lag`, `nos_cluster_elections_total`)
/// with live Raft state changes.
pub fn spawn_cluster_metrics_watcher(node: Arc<ClusterNode>) -> tokio::task::JoinHandle<()> {
    let initial = node.status();
    let mut last_term = initial.term;
    observability::observe_cluster_status(&initial);
    let mut events = node.subscribe_events().ok();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            match events.as_mut() {
                Some(rx) => {
                    tokio::select! {
                        _ = ticker.tick() => {}
                        ev = rx.recv() => {
                            match ev {
                                Ok(ClusterEvent::BecomesLeader { term }) => {
                                    observability::observe_cluster_election();
                                    last_term = last_term.max(term);
                                }
                                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                    events = None;
                                }
                            }
                        }
                    }
                }
                None => {
                    ticker.tick().await;
                }
            }
            let status = node.status();
            if matches!(status.role, Role::Deactivated) && status.node_id == 0 {
                observability::observe_cluster_status(&status);
                break;
            }
            if last_term > 0 && status.term > last_term {
                observability::observe_cluster_election();
            }
            if status.term > 0 {
                last_term = status.term;
            }
            observability::observe_cluster_status(&status);
        }
    })
}

fn role_text(role: Role) -> &'static str {
    match role {
        Role::Leader => "leader",
        Role::Follower => "follower",
        Role::Candidate => "candidate",
        Role::Learner => "learner",
        Role::Deactivated => "deactivated",
    }
}

fn log_state_text(state: LogState) -> &'static str {
    match state {
        LogState::ToSynced => "in-sync",
        LogState::Late => "late",
        LogState::SnapshotRequired => "snapshot-required",
        LogState::Unreachable => "unreachable",
    }
}

/// Computes whether `status` currently reflects an active Raft quorum with a reachable leader.
pub fn cluster_has_quorum(status: &ClusterStatus) -> bool {
    let voters_total = status
        .members
        .iter()
        .filter(|m| !matches!(m.role, Role::Learner))
        .count();
    let reachable_voters = status
        .members
        .iter()
        .filter(|m| !matches!(m.role, Role::Learner) && (m.id == status.node_id || m.reachable))
        .count();
    let leader_reachable = status.leader.as_ref().is_some_and(|l| {
        l.id == status.node_id || status.members.iter().any(|m| m.id == l.id && m.reachable)
    });
    match status.role {
        Role::Leader => voters_total > 0 && reachable_voters.saturating_mul(2) > voters_total,
        Role::Follower | Role::Learner => voters_total > 0 && leader_reachable,
        Role::Candidate | Role::Deactivated => false,
    }
}

/// Projects `status` into `/nos-cluster:cluster-state` inside `tree`.
pub fn project_cluster_state_tree(
    schema: &Arc<YangContext>,
    tree: &mut DataTree,
    status: &ClusterStatus,
) -> Result<(), NorthError> {
    if schema.module_ref("nos-cluster").is_none() {
        return Ok(());
    }
    let set_leaf = |tree: &mut DataTree, path: &str, value: &str| -> Result<(), NorthError> {
        let parsed = DataPath::parse(path).map_err(|e| NorthError::Data(Box::new(e)))?;
        tree.define_text(&parsed, value)
            .map_err(|e| NorthError::Data(Box::new(e)))
    };
    let quorum = cluster_has_quorum(status);
    set_leaf(
        tree,
        "/nos-cluster:cluster-state/node-id",
        &status.node_id.to_string(),
    )?;
    set_leaf(
        tree,
        "/nos-cluster:cluster-state/role",
        role_text(status.role),
    )?;
    set_leaf(
        tree,
        "/nos-cluster:cluster-state/term",
        &status.term.to_string(),
    )?;
    if let Some(leader) = &status.leader {
        set_leaf(
            tree,
            "/nos-cluster:cluster-state/leader-id",
            &leader.id.to_string(),
        )?;
        set_leaf(
            tree,
            "/nos-cluster:cluster-state/leader-address",
            &leader.address,
        )?;
    }
    set_leaf(
        tree,
        "/nos-cluster:cluster-state/quorum",
        if quorum { "true" } else { "false" },
    )?;
    set_leaf(
        tree,
        "/nos-cluster:cluster-state/read-only",
        if status.read_only { "true" } else { "false" },
    )?;
    set_leaf(
        tree,
        "/nos-cluster:cluster-state/last-applied-commit",
        &status.last_applied.0.to_string(),
    )?;
    set_leaf(
        tree,
        "/nos-cluster:cluster-state/active-protocol",
        &status.active_protocol.to_string(),
    )?;
    for member in &status.members {
        let base = format!("/nos-cluster:cluster-state/member[id='{}']", member.id);
        let entry_path = DataPath::parse(&base).map_err(|e| NorthError::Data(Box::new(e)))?;
        tree.create(&entry_path)
            .map_err(|e| NorthError::Data(Box::new(e)))?;
        set_leaf(tree, &format!("{base}/address"), &member.address)?;
        set_leaf(tree, &format!("{base}/role"), role_text(member.role))?;
        set_leaf(
            tree,
            &format!("{base}/log-state"),
            log_state_text(member.log_state),
        )?;
        set_leaf(
            tree,
            &format!("{base}/lag-entries"),
            &member.delay.to_string(),
        )?;
        set_leaf(
            tree,
            &format!("{base}/reachable"),
            if member.reachable { "true" } else { "false" },
        )?;
    }
    Ok(())
}

fn operation_leaf_string(entry: &OperationTree, target_name: &str) -> Option<String> {
    entry.nodes.iter().find_map(|node| match node {
        NodeOperation::Leaf { node: id, value }
            if entry
                .schema
                .node_by_id(*id)
                .is_some_and(|n| n.name() == target_name) =>
        {
            Some(value.canonical_form())
        }
        _ => None,
    })
}

fn escape_json_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn map_cluster_protocol_error(error: ClusterError) -> NorthError {
    match error {
        ClusterError::LeaderStep { known_leader } => {
            let mut info = Vec::new();
            if let Some(leader) = known_leader {
                info.push(("leader".to_owned(), leader));
            }
            NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationFailed,
                path: None,
                message: "this node is not the cluster leader".to_owned(),
                app_tag: Some("not-leader".to_owned()),
                info,
            }
        }
        ClusterError::QuorumLost => NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::OperationFailed,
            path: None,
            message: "the cluster majority is unavailable".to_owned(),
            app_tag: Some("not-leader".to_owned()),
            info: Vec::new(),
        },
        ClusterError::Storage(StorageError::ReadOnly) => NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::AccessDenied,
            path: None,
            message: "the cluster is in read-only mode".to_owned(),
            app_tag: Some("cluster-read-only".to_owned()),
            info: Vec::new(),
        },
        ClusterError::Storage(other) => NorthError::Storage(Box::new(other)),
        other => NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::OperationFailed,
            path: None,
            message: other.to_string(),
            app_tag: None,
            info: Vec::new(),
        },
    }
}

fn map_cluster_cli_error(error: ClusterError) -> NorthError {
    match error {
        ClusterError::LeaderStep { known_leader } => {
            NorthError::Storage(Box::new(StorageError::LeaderStep { known_leader }))
        }
        ClusterError::QuorumLost => NorthError::Storage(Box::new(StorageError::QuorumLost)),
        ClusterError::Storage(other) => NorthError::Storage(Box::new(other)),
        other => NorthError::Storage(Box::new(StorageError::JoinRefused {
            reason: other.to_string(),
        })),
    }
}

/// Executes a `nos-cluster` YANG RPC if `entry` names one; returns `Ok(None)` when `entry`
/// belongs to another module or operation.
pub async fn execute_cluster_yang_rpc(
    schema: &Arc<YangContext>,
    node: Option<&Arc<ClusterNode>>,
    cluster_name: &str,
    entry: &OperationTree,
) -> Result<Option<Option<OperationTree>>, NorthError> {
    let Some(op_name) = entry.operation.steps().last().map(|s| s.name.as_str()) else {
        return Ok(None);
    };
    if !matches!(
        op_name,
        "cluster-transfer-leadership"
            | "cluster-set-read-only"
            | "cluster-add-node"
            | "cluster-remove-node"
    ) {
        return Ok(None);
    }
    let Some(node) = node else {
        return Err(NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::OperationFailed,
            path: None,
            message: "cluster mode is not enabled on this server".to_owned(),
            app_tag: None,
            info: Vec::new(),
        });
    };
    let result_text = match op_name {
        "cluster-transfer-leadership" => {
            let target = match operation_leaf_string(entry, "target-node-id") {
                Some(raw) => Some(raw.parse::<u64>().map_err(|_| NorthError::Usage {
                    message: "target-node-id must be a positive integer".to_owned(),
                })?),
                None => None,
            };
            node.transfer_leadership(target)
                .await
                .map_err(map_cluster_protocol_error)?;
            match target {
                Some(id) => format!("leadership transfer requested toward node {id}"),
                None => "leadership step-down requested".to_owned(),
            }
        }
        "cluster-set-read-only" => {
            let enabled = match operation_leaf_string(entry, "enabled").as_deref() {
                Some("true") => true,
                Some("false") => false,
                _ => {
                    return Err(NorthError::Usage {
                        message: "enabled must be true or false".to_owned(),
                    });
                }
            };
            node.set_read_only(enabled)
                .await
                .map_err(map_cluster_protocol_error)?;
            format!("cluster read-only set to {enabled}")
        }
        "cluster-add-node" => {
            let id = operation_leaf_string(entry, "node-id")
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|id| *id > 0)
                .ok_or_else(|| NorthError::Usage {
                    message: "node-id must be a positive integer".to_owned(),
                })?;
            let address = operation_leaf_string(entry, "address")
                .filter(|a| !a.trim().is_empty())
                .ok_or_else(|| NorthError::Usage {
                    message: "address is required".to_owned(),
                })?;
            node.add_member(PairConfigure {
                id,
                address: address.clone(),
                name: cluster_name.to_owned(),
            })
            .await
            .map_err(map_cluster_protocol_error)?;
            format!("node {id} ({address}) added and promoted to voter")
        }
        "cluster-remove-node" => {
            let id = operation_leaf_string(entry, "node-id")
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|id| *id > 0)
                .ok_or_else(|| NorthError::Usage {
                    message: "node-id must be a positive integer".to_owned(),
                })?;
            node.remove_member(id)
                .await
                .map_err(map_cluster_protocol_error)?;
            format!("node {id} removed from cluster")
        }
        _ => return Ok(None),
    };
    let payload = format!(
        "{{\"nos-cluster:output\":{{\"result\":\"{}\"}}}}",
        escape_json_string(&result_text)
    )
    .into_bytes();
    let output_tree = decoder_operation_json(
        schema,
        &payload,
        &JsonDecodingContext::OperationOutput(entry.operation.clone()),
        &JsonDecodingOptions::default(),
    )
    .map_err(|e| NorthError::Data(Box::new(e)))?;
    Ok(Some(Some(output_tree)))
}

/// Returns `true` when `args` (with or without J2 global options) invokes a J8 `cluster`, `queue`,
/// or `update` CLI command handled by [`nos_north::commands::execute_j8`].
pub fn is_j8_command(args: &[String]) -> bool {
    let tokens = match separate_globals_j2(args) {
        Ok((_, rest)) => rest,
        Err(_) => args,
    };
    match tokens.first().map(String::as_str) {
        Some("cluster" | "queue" | "commit-queue" | "update") => true,
        Some("show") => {
            (tokens.len() == 3
                && tokens.get(1).map(String::as_str) == Some("devices")
                && tokens.get(2).map(String::as_str) == Some("commit-queue"))
                || (tokens.len() == 2 && tokens.get(1).map(String::as_str) == Some("commit-queue"))
        }
        Some("devices") => tokens.get(1).map(String::as_str) == Some("commit-queue"),
        _ => false,
    }
}

struct SilentQueueAlarms;

impl AlarmQueueSignal for SilentQueueAlarms {
    fn raise(&self, _: AlarmQueue, _: IdElement, _: Option<&DeviceId>, _: &str) {}
    fn erase(&self, _: AlarmQueue, _: IdElement, _: Option<&DeviceId>) {}
}

/// Synchronous J8 command adapter (`ClusterEngine` + `CommitQueueEngine`) backed by the live
/// [`ClusterNode`] and durable [`Store`].
#[derive(Clone)]
pub struct ServerClusterAdmin {
    store: Arc<Store>,
    cluster: Option<Arc<ClusterNode>>,
    cluster_name: String,
    queue_settings: QueueSettings,
}

impl ServerClusterAdmin {
    /// Builds a J8 command adapter for a daemon or offline CLI invocation.
    pub fn new(
        store: Arc<Store>,
        cluster: Option<Arc<ClusterNode>>,
        cluster_name: String,
        queue_settings: QueueSettings,
    ) -> Self {
        Self {
            store,
            cluster,
            cluster_name,
            queue_settings,
        }
    }

    fn require_cluster(&self) -> Result<&Arc<ClusterNode>, NorthError> {
        self.cluster.as_ref().ok_or_else(|| {
            NorthError::Storage(Box::new(StorageError::JoinRefused {
                reason: "cluster mode is not configured on this node".to_owned(),
            }))
        })
    }

    fn check_queue_writable(&self) -> Result<(), NorthError> {
        if let Some(node) = &self.cluster {
            node.refuse_if_follower().map_err(map_cluster_cli_error)?;
        }
        Ok(())
    }

    fn open_queue(&self) -> Result<CommitQueue, NorthError> {
        CommitQueue::open(
            Arc::clone(&self.store),
            self.queue_settings.clone(),
            Arc::new(SilentQueueAlarms),
        )
        .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn block_on_future<T, F>(future: F) -> Result<T, NorthError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, NorthError>> + Send + 'static,
    {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            handle.spawn(async move {
                let _ = tx.send(future.await);
            });
            let recv_res = if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
            {
                tokio::task::block_in_place(|| rx.recv())
            } else {
                rx.recv()
            };
            return recv_res
                .map_err(|_| NorthError::Storage(Box::new(StorageError::QuorumLost)))?;
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| NorthError::Io {
                path: std::path::PathBuf::from("tokio-runtime"),
                message: e.to_string(),
            })?;
        rt.block_on(future)
    }
}

impl ClusterEngine for ServerClusterAdmin {
    fn cluster_status(&self) -> Result<ClusterStatus, NorthError> {
        Ok(self.require_cluster()?.status())
    }

    fn cluster_add(&self, id: u64, address: &str) -> Result<(), NorthError> {
        let node = Arc::clone(self.require_cluster()?);
        let pair = PairConfigure {
            id,
            address: address.to_owned(),
            name: self.cluster_name.clone(),
        };
        Self::block_on_future(
            async move { node.add_member(pair).await.map_err(map_cluster_cli_error) },
        )
    }

    fn cluster_remove(&self, id: u64) -> Result<(), NorthError> {
        let node = Arc::clone(self.require_cluster()?);
        Self::block_on_future(
            async move { node.remove_member(id).await.map_err(map_cluster_cli_error) },
        )
    }

    fn cluster_transfer(&self, to: Option<u64>) -> Result<(), NorthError> {
        let node = Arc::clone(self.require_cluster()?);
        Self::block_on_future(async move {
            node.transfer_leadership(to)
                .await
                .map_err(map_cluster_cli_error)
        })
    }

    fn cluster_reset(&self, force: bool) -> Result<(), NorthError> {
        let node = Arc::clone(self.require_cluster()?);
        Self::block_on_future(
            async move { node.reset_node(force).await.map_err(map_cluster_cli_error) },
        )
    }

    fn cluster_read_only(&self, active: bool) -> Result<(), NorthError> {
        let node = Arc::clone(self.require_cluster()?);
        Self::block_on_future(async move {
            node.set_read_only(active)
                .await
                .map_err(map_cluster_cli_error)
        })
    }

    fn launch_update(&self, version: u16) -> Result<(), NorthError> {
        let node = Arc::clone(self.require_cluster()?);
        Self::block_on_future(async move {
            node.activate_version(version)
                .await
                .map_err(map_cluster_cli_error)
        })
    }

    fn update_status(&self) -> Result<UpdateSummary, NorthError> {
        let status = self.require_cluster()?.status();
        Ok(UpdateSummary {
            state: SummaryState::ActiveProtocol,
            node: Some(status.node_id),
            step: Some(format!("protocol {}", status.active_protocol)),
        })
    }

    fn cancel_update(&self) -> Result<(), NorthError> {
        let _ = self.require_cluster()?;
        Err(NorthError::Storage(Box::new(StorageError::JoinRefused {
            reason: "no rolling protocol upgrade is currently in progress".to_owned(),
        })))
    }
}

impl CommitQueueEngine for ServerClusterAdmin {
    fn queue_list(&self, filter: &QueueFilter) -> Result<Vec<ItemSummary>, NorthError> {
        self.open_queue()?
            .list_entries(filter.clone())
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_detail(&self, id: IdElement) -> Result<ElementDetail, NorthError> {
        let queue = self.open_queue()?;
        let summaries = queue
            .list_entries(QueueFilter::default())
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))?;
        let summary = summaries.into_iter().find(|s| s.id == id).ok_or_else(|| {
            NorthError::CommitQueue(Box::new(nos_txn::errors::CommitQueueError::UnknownItem {
                id,
            }))
        })?;
        let item = queue
            .detail(id)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))?
            .ok_or_else(|| {
                NorthError::CommitQueue(Box::new(nos_txn::errors::CommitQueueError::UnknownItem {
                    id,
                }))
            })?;
        let changes = item
            .changes
            .iter()
            .map(|(dev, ch)| (dev.clone(), usize::from(!ch.difference_encoded.is_empty())))
            .collect();
        let errors = summary.transient_errors.clone();
        Ok(ElementDetail {
            summary,
            option_error: item.option_error,
            changes,
            errors,
            configuration_content: String::new(),
            internal_path: None,
        })
    }

    fn queue_terminated(&self, limit: usize) -> Result<Vec<TerminatedItem>, NorthError> {
        self.open_queue()?
            .terminated_ones(limit)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_delete(&self, id: IdElement) -> Result<(), NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .delete(id)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_lock(&self, id: IdElement) -> Result<(), NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .acquire_lock(id)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_unlock(&self, id: IdElement) -> Result<(), NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .unlock(id)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_purge(&self, devices: &[DeviceId]) -> Result<usize, NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .purge(devices)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_prune(&self, id: IdElement, devices: &[DeviceId]) -> Result<usize, NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .prune(id, devices)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_clear(&self) -> Result<usize, NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .clear()
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_retry(&self, id: IdElement) -> Result<(), NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .retry(id)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_define_atomic(&self, id: IdElement, mode: Mode) -> Result<(), NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .define_atomic(id, mode)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_add_lock(
        &self,
        devices: &[DeviceId],
        blocking: bool,
    ) -> Result<IdElement, NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .add_lock(devices, blocking)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn queue_wait(
        &self,
        id: Option<IdElement>,
        timeout: Option<Duration>,
    ) -> Result<WaitResult, NorthError> {
        let queue = self.open_queue()?;
        Self::block_on_future(async move {
            let res = match id {
                Some(id) => queue.wait(id, timeout).await,
                None => queue.wait_empty(timeout).await,
            };
            res.map_err(|e| NorthError::CommitQueue(Box::new(e)))
        })
    }

    fn queue_rollback(&self, id: IdElement) -> Result<IdElement, NorthError> {
        self.check_queue_writable()?;
        self.open_queue()?
            .rollback_terminated(id)
            .map_err(|e| NorthError::CommitQueue(Box::new(e)))
    }

    fn apply_queue(
        &self,
        _arguments: &[String],
        _options: &CliQueueOptions,
    ) -> Result<Deposition, NorthError> {
        self.check_queue_writable()?;
        Err(NorthError::Usage {
            message: "queued commits must be submitted via RESTCONF, NETCONF, JSON-RPC, or interactive CLI `commit commit-queue`".to_owned(),
        })
    }
}
