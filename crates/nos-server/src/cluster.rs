//! Cycle de vie du nœud serveur membre d'une grappe Raft.

use std::{
    collections::HashSet,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use nos_store::{
    errors::StorageError,
    engine::{Store, CommitNumber},
    replication::{ConfigCluster, ClusterEvent, Cluster, Role, ClusterStatus},
};

/// Configuration de la grappe et version maximale de protocole annoncée localement.
#[derive(Debug, Clone)]
pub struct ConfigNode {
    /// Paramètres du nœud Raft local.
    pub cluster: ConfigCluster,
    /// Version maximale annoncée par ce binaire.
    pub max_protocol: u16,
    /// Crée une nouvelle grappe au démarrage si vrai.
    pub create: bool,
}

/// Résumé de la reprise des intentions de transactions après élection.
#[derive(Debug, Clone, Default)]
pub struct ResumptionReport {
    /// Nombre de transactions inachevées ramenées à la copie de référence.
    pub transactions_resumed: u32,
    /// Nombre d'éléments de file vérifiés pendant la reprise.
    pub elements_queue_verified: u32,
}

/// Catégories sûres retournées par les tâches de meneur; aucun texte libre n'est propagé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskErrorCategory {
    /// La reprise d'une intention a échoué.
    Resumption,
    /// La vérification de file a échoué.
    File,
    /// Le démarrage des tâches a échoué.
    Startup,
}

/// Tâches applicatives qui suivent l'état de meneur.
pub trait LeaderTasks: Send + Sync {
    /// Termine les intentions laissées par l'ancien meneur sans renvoi aveugle.
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>;
    /// Démarre les tâches réservées au meneur pour le mandat donné.
    fn start(
        &self,
        term: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskErrorCategory>> + Send + '_>>;
    /// Arrête les tâches réservées au meneur.
    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Interface d'émission et d'effacement des alarmes de grappe.
pub trait ClusterAlarmSignal: Send + Sync {
    /// Lève une alarme avec son type, le membre optionnel et un texte sans secret.
    fn raise(&self, alarm_type: &'static str, node: Option<u64>, text: &str);
    /// Efface l'alarme de ce type pour le membre optionnel.
    fn erase(&self, alarm_type: &'static str, node: Option<u64>);
}

/// Identité d'alarme lorsque le nœud est perdu.
pub const NODE_ALARM_LOST: &str = "nos-grappe-noeud-perdu";
/// Identité d'alarme lorsque la majorité est perdue.
pub const QUORUM_ALARM_LOST: &str = "nos-grappe-quorum-perdu";
/// Identité d'alarme lorsque le journal d'un membre est en retard.
pub const NODE_ALARM_LATE: &str = "nos-grappe-noeud-en-retard";
/// Identité d'alarme lorsque l'admission d'un membre est refusée.
pub const NODE_ALARM_REFUSED: &str = "nos-grappe-noeud-refuse";

/// Erreur exposée par la gestion de grappe du serveur.
#[derive(Debug)]
pub enum ClusterError {
    /// Le nœud local n'est pas meneur; l'adresse connue est donnée si possible.
    LeaderStep {
        /// Adresse du meneur connue localement.
        known_leader: Option<String>,
    },
    /// La majorité des membres n'est pas disponible.
    QuorumLost,
    /// Un ou plusieurs membres sont injoignables pendant une mise à jour.
    IncompleteCluster {
        /// Identifiants des membres injoignables.
        unreachable: Vec<u64>,
    },
    /// Le membre redémarré n'est pas revenu synchronisé dans le délai prévu.
    NodeNotReturned {
        /// Identifiant du membre qui n'est pas revenu.
        id: u64,
    },
    /// Une orchestration a été annulée avant l'activation du protocole cible.
    WasCancelled,
    /// L'activation est déjà validée et ne peut plus être annulée.
    AlreadyActivated,
    /// Une tâche applicative de transition de meneur a échoué.
    Tasks(TaskErrorCategory),
    /// Une opération du magasin ou de Raft a échoué.
    Storage(StorageError),
}

impl fmt::Display for ClusterError {
    /// Formate l'erreur avec son contexte utile à l'opérateur.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LeaderStep { known_leader } => write!(
                f,
                "ce nœud n'est pas meneur (meneur connu : {known_leader:?})"
            ),
            Self::QuorumLost => f.write_str("quorum de grappe perdu"),
            Self::IncompleteCluster { unreachable } => write!(
                f,
                "grappe incomplète, membres injoignables : {unreachable:?}"
            ),
            Self::NodeNotReturned { id } => write!(f, "le nœud {id} n'est pas revenu synchronisé"),
            Self::WasCancelled => f.write_str("mise à jour annulée"),
            Self::AlreadyActivated => f.write_str("la version de protocole est déjà activée"),
            Self::Tasks(_) => f.write_str("échec des tâches de meneur (détail expurgé)"),
            Self::Storage(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ClusterError {}

impl From<StorageError> for ClusterError {
    /// Enveloppe une erreur du magasin sans perdre sa variante typée.
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

/// Jeton opaque associé au mandat de meneur courant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderToken {
    /// Mandat Raft au moment de l'émission du jeton.
    pub term: u64,
}

/// Serveur local qui relie les tâches d'application à la grappe Raft.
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

/// Serveur local qui relie les tâches d'application à la grappe Raft.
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
    /// Démarre le nœud, branche les écritures sur Raft et traite les changements de rôle.
    pub async fn start(
        mut config: ConfigNode,
        store: Arc<Store>,
        tasks: Arc<dyn LeaderTasks>,
        alarms: Arc<dyn ClusterAlarmSignal>,
    ) -> Result<Self, ClusterError> {
        let timeout = config.cluster.timeouts.network_timeout;
        // L'API du magasin décrit dans `pairs` les autres votants. Certains
        // appelants fournissent la liste complète, nœud local inclus.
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
                        "la majorité de la grappe est perdue",
                    ),
                    Ok(ClusterEvent::QuorumFound) => {
                        alarm(&task_state, QUORUM_ALARM_LOST, None, false, "")
                    }
                    Ok(ClusterEvent::NodeLost { id }) => alarm(
                        &task_state,
                        NODE_ALARM_LOST,
                        Some(id),
                        true,
                        "un membre de la grappe ne répond plus",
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
                        "ce nœud est désactivé par la grappe",
                    ),
                    Ok(ClusterEvent::ActiveProtocol(_) | ClusterEvent::ReadOnly(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        update_alarm_delay(&task_state)
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
                if task_state.stopped.load(std::sync::atomic::Ordering::Acquire) {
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
    /// Rend un jeton seulement si le nœud est meneur et détient le quorum.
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
        Ok(LeaderToken {
            term: status.term,
        })
    }
    /// Refuse une écriture sur un suiveur avant tout travail applicatif.
    pub fn refuse_if_follower(&self) -> Result<(), ClusterError> {
        self.token().map(|_| ())
    }
    /// Rend le statut des membres et du journal local.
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
    /// Attend une lecture confirmée par le quorum et rend le numéro de commit courant.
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
    /// Arrête les tâches de meneur puis le moteur Raft.
    pub async fn stop(self) -> Result<(), ClusterError> {
        self.state
            .stopped
            .store(true, std::sync::atomic::Ordering::Release);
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
        if let Ok(mut guard) = self.watcher.lock()
            && let Some(task) = guard.take()
        {
            task.abort();
        }
        Ok(())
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
        state.active_leader
            .store(false, std::sync::atomic::Ordering::Release);
        alarm(
            state,
            NODE_ALARM_REFUSED,
            None,
            true,
            "la reprise des intentions a échoué",
        );
        return;
    }
    if tokio::time::timeout(state.timeout, state.tasks.start(term))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        state.active_leader
            .store(false, std::sync::atomic::Ordering::Release);
        let _ = tokio::time::timeout(state.timeout, state.tasks.stop()).await;
        alarm(
            state,
            NODE_ALARM_REFUSED,
            None,
            true,
            "le démarrage des tâches de meneur a échoué",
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
    state.active_leader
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
                "le journal du membre est en retard",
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
}
