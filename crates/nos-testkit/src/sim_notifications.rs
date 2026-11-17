//! Simulator notifications: RFC 5277 stream with replay, dynamic subscriptions RFC 8639 and
//! YANG-Push RFC 8641 (periodic and on-change, with dampening).
//!
//! J7 contract (WP702, section 7). Bodies implemented by WP724, which also wires
//! this module into `sim_netconf.rs` (RPC processing, interleaved sending on the SSH session).
//! The gNMI `Subscribe` of the simulator already exists (`sim_gnmi`, J5) and is not touched.
//!
//! **Independent oracle**: this module depends neither on `nos-connect` nor on `nos-devices`;
//! it has its own constants, its own time format and its own types.
//!
//! **J0 and J2 unchanged**: the simulator announces `:notification:1.0`, `:interleave:1.0`,
//! `ietf-subscribed-notifications` and `ietf-yang-push` **only** if the configuration puts them in
//! `ConfigSimulator::capabilities_additional`; without them, any RPC of this module receives the
//! same `<rpc-error>` as before J7 (unknown element). No field is
//! added to `ConfigSimulator` (literals of this structure exist in the
//! locked tests): the settings go through [`SimNotifications::configure`].
//!
//! Time: like the rest of the simulator, as a duration since the Unix
//! epoch supplied by the caller (`now`); with the manual clock, `SimulatorHandle::advance` also
//! advances the periodic subscriptions and the dampening (WP724 wiring).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use thiserror::Error;

use crate::sim_store::{Datastore, RpcError, NodeXml, TagError, protocol_error};

/// Capability `:notification:1.0` (RFC 5277).
///
/// ```
/// assert!(nos_testkit::sim_notifications::CAP_NOTIFICATION.ends_with("notification:1.0"));
/// ```
pub const CAP_NOTIFICATION: &str = "urn:ietf:params:netconf:capability:notification:1.0";

/// Capability `:interleave:1.0` (RFC 5277).
///
/// ```
/// assert!(nos_testkit::sim_notifications::CAP_INTERLEAVE.ends_with("interleave:1.0"));
/// ```
pub const CAP_INTERLEAVE: &str = "urn:ietf:params:netconf:capability:interleave:1.0";

/// RFC 5277 notifications namespace.
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_NOTIFICATION.ends_with("notification:1.0"));
/// ```
pub const NS_NOTIFICATION: &str = "urn:ietf:params:xml:ns:netconf:notification:1.0";

/// `replayComplete`, `notificationComplete` and `/netconf/streams` namespace.
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_NETMOD_NOTIFICATION.ends_with("netmod:notification"));
/// ```
pub const NS_NETMOD_NOTIFICATION: &str = "urn:ietf:params:xml:ns:netmod:notification";

/// `ietf-subscribed-notifications` namespace (RFC 8639).
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_SUBSCRIBED_NOTIFICATIONS.ends_with("ietf-subscribed-notifications"));
/// ```
pub const NS_SUBSCRIBED_NOTIFICATIONS: &str =
    "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";

/// `ietf-yang-push` namespace (RFC 8641).
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_YANG_PUSH.ends_with("ietf-yang-push"));
/// ```
pub const NS_YANG_PUSH: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";

/// YANG Patch namespace (RFC 8072), content of `push-change-update`.
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_YANG_PATCH.ends_with("ietf-yang-patch"));
/// ```
pub const NS_YANG_PATCH: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-patch";

/// Error from driving the simulated notifications.
///
/// ```
/// use nos_testkit::sim_notifications::SimulationError;
/// assert!(SimulationError::ClosedChannel.to_string().contains("fermé"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SimulationError {
    /// No session is subscribed to the stream: the event is archived anyway for replay.
    #[error("aucune session abonnée au flux {flow}")]
    AbsentSession {
        /// Stream name.
        flow: String,
    },
    /// The simulator is stopped.
    #[error("canal de notifications fermé")]
    ClosedChannel,
    /// Undeclared stream.
    #[error("flux inconnu : {flow}")]
    UnknownFlow {
        /// Stream name.
        flow: String,
    },
    /// Unknown subscription.
    #[error("abonnement inconnu : {id}")]
    UnknownSubscription {
        /// `subscription-id`.
        id: u32,
    },
    /// Unusable XML content (empty element, no name).
    #[error("XML de notification invalide : {reason}")]
    Xml {
        /// Reason.
        reason: String,
    },
    /// Setting rejected (zero capacity, zero period...).
    #[error("paramètre invalide : {reason}")]
    InvalidParameter {
        /// Reason.
        reason: String,
    },
}

/// A stream declared by the simulator (`/netconf/streams`).
///
/// ```
/// use nos_testkit::sim_notifications::SimulatedFlow;
/// let f = SimulatedFlow { name: "NETCONF".to_owned(), description: None, replay: true };
/// assert!(f.replay);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedFlow {
    /// Name.
    pub name: String,
    /// Description.
    pub description: Option<String>,
    /// `replaySupport`.
    pub replay: bool,
}

/// Notification settings of the simulator.
///
/// ```
/// let c = nos_testkit::sim_notifications::ConfigSimulatedNotifications::by_default();
/// assert_eq!(c.flow[0].name, "NETCONF");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSimulatedNotifications {
    /// Declared streams; `NETCONF` is always present (added if missing, RFC 5277 §3.2.3).
    pub flow: Vec<SimulatedFlow>,
    /// Events kept per stream for replay (circular buffer, default 1,024).
    pub replay_size: usize,
    /// Maximum bytes kept per replay history (default 16 MiB).
    pub replay_per_flow_max_bytes: usize,
    /// Messages waiting to be sent per session (default 1,024 and 16 MiB); beyond
    /// that, the simulator **drops** the excess messages and counts them ([`SimNotifications::lost`]).
    pub queue_per_session: usize,
    /// Maximum cumulative bytes in each session's queue (default 16 MiB).
    pub queue_per_session_max_bytes: usize,
    /// Simultaneous simulated sessions (default 64).
    pub sessions_max: usize,
    /// Declared streams (default 32).
    pub flow_max: usize,
    /// Budget shared between queues and replay histories (default 256 MiB).
    pub total_max_bytes: usize,
    /// Minimum accepted period for `periodic`, in centiseconds
    /// (default 10); below that: rejection with `period-hint`.
    pub period_min_cs: u32,
    /// Minimum accepted damping for `on-change`, in centiseconds (default 0).
    pub damping_min_cs: u32,
    /// Dynamic subscriptions per session (default 16).
    pub session_max_subscriptions: usize,
}

impl ConfigSimulatedNotifications {
    /// Stream `NETCONF` with replay 1,024 / 16 MiB, per-session queue 1,024 / 16 MiB, 64 sessions,
    /// 32 streams, shared budget 256 MiB, 10 cs, 0 cs, 16 subscriptions per session.
    ///
    /// ```
    /// let c = nos_testkit::sim_notifications::ConfigSimulatedNotifications::by_default();
    /// assert_eq!(c.replay_size, 1024);
    /// ```
    pub fn by_default() -> ConfigSimulatedNotifications {
        ConfigSimulatedNotifications {
            flow: vec![SimulatedFlow {
                name: "NETCONF".to_owned(),
                description: None,
                replay: true,
            }],
            replay_size: 1024,
            replay_per_flow_max_bytes: 16 * 1024 * 1024,
            queue_per_session: 1024,
            queue_per_session_max_bytes: 16 * 1024 * 1024,
            sessions_max: 64,
            flow_max: 32,
            total_max_bytes: 256 * 1024 * 1024,
            period_min_cs: 10,
            damping_min_cs: 0,
            session_max_subscriptions: 16,
        }
    }

    /// Validates all numbers and budgets against the J7 maxima before any queue or archive is created.
    pub fn verify(&self) -> Result<(), SimulationError> {
        let invalid = |reason: &str| SimulationError::InvalidParameter {
            reason: reason.into(),
        };
        if self.flow.is_empty()
            || self.flow.len() > self.flow_max
            || self.replay_size == 0
            || self.replay_size > 1024
            || self.replay_per_flow_max_bytes == 0
            || self.queue_per_session == 0
            || self.queue_per_session > 4096
            || self.queue_per_session_max_bytes == 0
            || self.sessions_max == 0
            || self.sessions_max > 64
            || self.flow_max == 0
            || self.flow_max > 32
            || self.total_max_bytes == 0
            || self.total_max_bytes > 256 * 1024 * 1024
            || self.session_max_subscriptions == 0
            || self.session_max_subscriptions > 16
            || self.period_min_cs == 0
            || self.period_min_cs > 10
            || self.replay_per_flow_max_bytes > 16 * 1024 * 1024
            || self.queue_per_session_max_bytes > 16 * 1024 * 1024
        {
            return Err(invalid("capacité hors des limites J7"));
        }
        let mut names = std::collections::HashSet::new();
        if self
            .flow
            .iter()
            .any(|f| f.name.is_empty() || f.name.len() > 256 || !names.insert(f.name.as_str()))
        {
            return Err(invalid("nom de flux vide, trop long ou dupliqué"));
        }
        if !names.contains("NETCONF") {
            return Err(invalid("le flux NETCONF doit être déclaré"));
        }
        Ok(())
    }
}

impl Default for ConfigSimulatedNotifications {
    fn default() -> ConfigSimulatedNotifications {
        ConfigSimulatedNotifications::by_default()
    }
}

/// An event to emit.
///
/// ```
/// use nos_testkit::sim_notifications::SimulatedNotification;
/// use nos_testkit::sim_store::NodeXml;
/// let n = SimulatedNotification { flow: "NETCONF".to_owned(), time: None, content: NodeXml::element(Some("urn:ex"), "evenement") };
/// assert!(n.time.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SimulatedNotification {
    /// Stream.
    pub flow: String,
    /// `eventTime` (duration since the Unix epoch); `None`: simulator clock.
    pub time: Option<Duration>,
    /// Content element.
    pub content: NodeXml,
}

impl fmt::Debug for SimulatedNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationSimulee")
            .field("flux", &self.flow)
            .field("heure", &self.time)
            .field("taille_contenu", &"[bornée]")
            .finish()
    }
}

/// Fault to inject into a YANG-Push subscription (client robustness tests).
///
/// ```
/// use nos_testkit::sim_notifications::InjectedDefault;
/// assert_ne!(InjectedDefault::PatchGap, InjectedDefault::IncompleteUpdate);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InjectedDefault {
    /// The next `push-change-update` skips a `patch-id`.
    PatchGap,
    /// The next send carries `incomplete-update`.
    IncompleteUpdate,
}

/// Kind of a simulated subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulatedSubscriptionKind {
    /// `<create-subscription>` RFC 5277.
    Rfc5277 {
        /// Stream.
        flow: String,
    },
    /// Periodic YANG-Push.
    Periodic {
        /// Period, in centiseconds.
        period_cs: u32,
    },
    /// On-change YANG-Push.
    OnChange {
        /// Damping, in centiseconds.
        damping_cs: u32,
    },
}

/// Observable state of a simulated subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedSubscriptionState {
    /// `subscription-id` (0 for an RFC 5277 subscription).
    pub id: u32,
    /// Session NETCONF.
    pub session: u32,
    /// Kind.
    pub kind: SimulatedSubscriptionKind,
    /// Suspended.
    pub suspended: bool,
    /// Next `patch-id`.
    pub next_patch: u32,
    /// Messages sent.
    pub sent_all: u64,
}

/// Driver for a simulator's notifications. `Clone` (shares the same state), `Send + Sync`.
///
/// Obtained through `SimulatorHandle::notifications()` (method added by WP724 in
/// `sim_netconf.rs`), or built alone to test the engine without network.
///
/// ```no_run
/// use nos_testkit::sim_notifications::{ConfigSimulatedNotifications, SimulatedNotification, SimNotifications};
/// use nos_testkit::sim_store::NodeXml;
/// # fn exemple() -> Result<(), nos_testkit::sim_notifications::SimulationError> {
/// let sim = SimNotifications::new(ConfigSimulatedNotifications::by_default())?;
/// sim.emit(SimulatedNotification { flow: "NETCONF".to_owned(), time: None, content: NodeXml::element(Some("urn:ex"), "evenement") })?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct SimNotifications {
    state: Arc<Mutex<InternalState>>,
}

struct Entry {
    time: Duration,
    xml: String,
}
struct Subscription {
    state: SimulatedSubscriptionState,
    flow: String,
    filter: Option<NodeXml>,
    datastore: Datastore,
    next_entry: Option<Duration>,
    waiting: Option<(Duration, NodeXml)>,
    default_value: Option<InjectedDefault>,
}
struct Session {
    tx: tokio::sync::mpsc::Sender<String>,
    lost: u64,
}
struct InternalState {
    config: ConfigSimulatedNotifications,
    sessions: BTreeMap<u32, Session>,
    history_log: BTreeMap<String, VecDeque<Entry>>,
    history_bytes: BTreeMap<String, usize>,
    subscriptions: BTreeMap<u32, Subscription>,
    next_id: u32,
}

impl fmt::Debug for SimNotifications {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimNotifications")
            .field(
                "flux",
                &self.state.lock().map(|e| e.config.flow.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}

impl SimNotifications {
    /// Engine alone, with these settings.
    ///
    /// # Errors
    ///
    /// [`SimulationError::InvalidParameter`] (zero capacity, empty or duplicate stream name).
    pub fn new(
        mut config: ConfigSimulatedNotifications,
    ) -> Result<SimNotifications, SimulationError> {
        if !config.flow.iter().any(|f| f.name == "NETCONF") {
            config.flow.push(SimulatedFlow {
                name: "NETCONF".into(),
                description: None,
                replay: true,
            });
        }
        config.verify()?;
        Ok(Self {
            state: Arc::new(Mutex::new(InternalState {
                config,
                sessions: BTreeMap::new(),
                history_log: BTreeMap::new(),
                history_bytes: BTreeMap::new(),
                subscriptions: BTreeMap::new(),
                next_id: 1,
            })),
        })
    }

    /// Replaces the settings (ongoing subscriptions are kept; the replay
    /// buffer is shortened if needed, keeping the most recent ones).
    ///
    /// # Errors
    ///
    /// [`SimulationError::InvalidParameter`].
    pub fn configure(
        &self,
        mut config: ConfigSimulatedNotifications,
    ) -> Result<(), SimulationError> {
        if !config.flow.iter().any(|f| f.name == "NETCONF") {
            config.flow.push(SimulatedFlow {
                name: "NETCONF".into(),
                description: None,
                replay: true,
            });
        }
        config.verify()?;
        if let Ok(mut e) = self.state.lock() {
            let InternalState {
                history_log,
                history_bytes,
                ..
            } = &mut *e;
            for (flow, h) in history_log {
                while h.len() > config.replay_size {
                    if let Some(evince) = h.pop_front()
                        && let Some(bytes) = history_bytes.get_mut(flow)
                    {
                        *bytes = bytes.saturating_sub(evince.xml.len());
                    }
                }
                while history_bytes.get(flow).copied().unwrap_or_default()
                    > config.replay_per_flow_max_bytes
                {
                    if let Some(evince) = h.pop_front()
                        && let Some(bytes) = history_bytes.get_mut(flow)
                    {
                        *bytes = bytes.saturating_sub(evince.xml.len());
                    } else {
                        break;
                    }
                }
            }
            e.config = config;
        }
        Ok(())
    }

    /// Emits an event: archived in the stream's replay buffer, then sent (`<notification>`
    /// envelope with `<eventTime>`) to each subscribed session whose filter matches.
    ///
    /// # Errors
    ///
    /// `UnknownFlow`, `Xml`; `AbsentSession` if no session is subscribed (archived
    /// anyway); `InvalidParameter` if the document exceeds 1 MiB (RFC 5277) or
    /// 16 MiB (YANG-Push); `ClosedChannel` if the simulator is stopped.
    pub fn emit(&self, notification: SimulatedNotification) -> Result<(), SimulationError> {
        let mut e = self.state.lock().map_err(|_| SimulationError::ClosedChannel)?;
        if !e.config.flow.iter().any(|f| f.name == notification.flow) {
            return Err(SimulationError::UnknownFlow {
                flow: notification.flow,
            });
        }
        if notification.content.name.is_empty() {
            return Err(SimulationError::Xml {
                reason: "élément sans nom".into(),
            });
        }
        let time = notification.time.unwrap_or(Duration::ZERO);
        let xml = notification_xml(time, notification.content.clone()).serialize();
        if xml.len() > 1024 * 1024 {
            return Err(SimulationError::InvalidParameter {
                reason: "notification dépasse 1 Mio".into(),
            });
        }
        let between = Entry {
            time,
            xml: xml.clone(),
        };
        let history_max = e.config.replay_size;
        let max_bytes = e.config.replay_per_flow_max_bytes;
        let entry_bytes = between.xml.len();
        let InternalState {
            history_log,
            history_bytes,
            ..
        } = &mut *e;
        let history = history_log.entry(notification.flow.clone()).or_default();
        history.push_back(between);
        let bytes = history_bytes
            .entry(notification.flow.clone())
            .or_default();
        *bytes = bytes.saturating_add(entry_bytes);
        while history.len() > history_max || *bytes > max_bytes {
            if let Some(evince) = history.pop_front() {
                *bytes = bytes.saturating_sub(evince.xml.len());
            } else {
                break;
            }
        }
        let recipients: Vec<u32> = e
            .subscriptions
            .values()
            .filter(|a| {
                !a.state.suspended
                    && a.flow == notification.flow
                    && filter_matches(a.filter.as_ref(), &notification.content)
            })
            .map(|a| a.state.session)
            .collect();
        let mut delivered = 0usize;
        for session in recipients {
            if let Some(s) = e.sessions.get(&session)
                && s.tx.try_send(xml.clone()).is_ok()
            {
                delivered += 1;
            }
        }
        if delivered > 0 {
            for a in e
                .subscriptions
                .values_mut()
                .filter(|a| a.flow == notification.flow && !a.state.suspended)
            {
                a.state.sent_all = a.state.sent_all.saturating_add(1);
            }
        }
        if delivered == 0 {
            Err(SimulationError::AbsentSession {
                flow: notification.flow,
            })
        } else {
            Ok(())
        }
    }

    /// Opens a session's send queue (called by `sim_netconf` on opening). The queue is
    /// bounded (`queue_per_session`); the messages are complete XML documents to be framed.
    pub fn open_session(&self, session: u32) -> tokio::sync::mpsc::Receiver<String> {
        let cap = self
            .state
            .lock()
            .map(|e| e.config.queue_per_session)
            .unwrap_or(1)
            .max(1);
        let (tx, rx) = tokio::sync::mpsc::channel(cap);
        if let Ok(mut e) = self.state.lock()
            && e.sessions.len() < e.config.sessions_max
        {
            e.sessions.insert(session, Session { tx, lost: 0 });
        }
        rx
    }

    /// Closes the session: its subscriptions disappear without
    /// notification (`<close-session>` is always handled, even when subscribed).
    pub fn close_session(&self, session: u32) {
        if let Ok(mut e) = self.state.lock() {
            e.sessions.remove(&session);
            e.subscriptions.retain(|_, a| a.state.session != session);
        }
    }

    /// Handles an RPC of this module (`create-subscription`, `establish-subscription`,
    /// `modify-subscription`, `delete-subscription`, `kill-subscription`, `<get>` of
    /// `/netconf/streams`). `None`: the RPC does not belong to this module. `Some(Ok(content))`: content of
    /// `<rpc-reply>` (`<ok/>`, `<id>`...). Replay notifications and `replayComplete` are sent
    /// to the session's queue **after** the reply.
    pub fn process_rpc(
        &self,
        session: u32,
        rpc: &NodeXml,
        interleave: bool,
        now: Duration,
    ) -> Option<Result<NodeXml, RpcError>> {
        let op = rpc.children.first()?;
        let name = op.name.as_str();
        if !matches!(
            name,
            "create-subscription"
                | "establish-subscription"
                | "modify-subscription"
                | "delete-subscription"
                | "kill-subscription"
        ) {
            return None;
        }
        let mut e = match self.state.lock() {
            Ok(x) => x,
            Err(_) => {
                return Some(Err(protocol_error(
                    TagError::OperationFailed,
                    "verrou du simulateur indisponible",
                )));
            }
        };
        let child = |n: &str| op.children.iter().find(|x| x.name == n);
        let val = |n: &str| child(n).and_then(|x| x.text.as_deref());
        let ok = || NodeXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "ok");
        match name {
            "create-subscription" | "establish-subscription" => {
                let _ = interleave;
                let flow = val("stream").unwrap_or("NETCONF").to_owned();
                if !e.config.flow.iter().any(|f| f.name == flow) {
                    return Some(Err(protocol_error(TagError::BadElement, "flux inconnu")));
                }
                if e.subscriptions
                    .values()
                    .filter(|a| a.state.session == session)
                    .count()
                    >= e.config.session_max_subscriptions
                {
                    return Some(Err(protocol_error(
                        TagError::ResourceDenied,
                        "limite d'abonnements atteinte",
                    )));
                }
                let id = if name == "create-subscription" {
                    0
                } else {
                    let id = e.next_id;
                    e.next_id = e.next_id.saturating_add(1);
                    id
                };
                let start = val("startTime").and_then(parse_time);
                let kind = if let Some(p) = op.children.iter().find(|n| n.name == "periodic") {
                    let cs = descendant_text(p, "period")
                        .and_then(|v| v.parse::<u32>().ok())
                        .filter(|v| *v >= e.config.period_min_cs && *v > 0);
                    let Some(cs) = cs else {
                        return Some(Err(protocol_error(
                            TagError::BadElement,
                            "period doit respecter la période minimale configurée",
                        )));
                    };
                    SimulatedSubscriptionKind::Periodic { period_cs: cs }
                } else if let Some(p) = op.children.iter().find(|n| n.name == "on-change") {
                    let cs = match descendant_text(p, "dampening-period") {
                        None => Some(0),
                        Some(v) => v
                            .parse::<u32>()
                            .ok()
                            .filter(|value| *value >= e.config.damping_min_cs),
                    };
                    let Some(cs) = cs else {
                        return Some(Err(protocol_error(
                            TagError::BadElement,
                            "dampening-period invalide ou inférieur au minimum configuré",
                        )));
                    };
                    SimulatedSubscriptionKind::OnChange {
                        damping_cs: cs,
                    }
                } else {
                    SimulatedSubscriptionKind::Rfc5277 { flow: flow.clone() }
                };
                let next = match kind {
                    SimulatedSubscriptionKind::Periodic { period_cs } => {
                        now.checked_add(Duration::from_millis(u64::from(period_cs) * 10))
                    }
                    _ => None,
                };
                e.subscriptions.insert(
                    id,
                    Subscription {
                        state: SimulatedSubscriptionState {
                            id,
                            session,
                            kind,
                            suspended: false,
                            next_patch: 1,
                            sent_all: 0,
                        },
                        flow: flow.clone(),
                        filter: op
                            .children
                            .iter()
                            .find(|x| x.name == "stream-filter")
                            .cloned(),
                        datastore: Datastore::Running,
                        next_entry: next,
                        waiting: None,
                        default_value: None,
                    },
                );
                let mut rep = if id == 0 {
                    ok()
                } else {
                    NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "establish-subscription")
                        .with_child(
                            NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "id")
                                .with_text(&id.to_string()),
                        )
                };
                if let Some(t) = start {
                    for ent in e
                        .history_log
                        .get(&flow)
                        .into_iter()
                        .flatten()
                        .filter(|x| x.time >= t)
                    {
                        if let Some(s) = e.sessions.get(&session) {
                            let _ = s.tx.try_send(ent.xml.clone());
                        }
                    }
                    if let Some(s) = e.sessions.get(&session) {
                        let end =
                            NodeXml::element(Some(NS_NOTIFICATION), "notification").with_child(
                                NodeXml::element(Some(NS_NETMOD_NOTIFICATION), "replayComplete"),
                            );
                        let _ = s.tx.try_send(end.serialize());
                    }
                }
                Some(Ok(std::mem::replace(&mut rep, NodeXml::element(None, ""))))
            }
            "modify-subscription" => {
                let id =
                    descendant_text(op, "subscription-id").and_then(|v| v.parse::<u32>().ok());
                let Some(id) = id else {
                    return Some(Err(protocol_error(
                        TagError::BadElement,
                        "subscription-id absent ou invalide",
                    )));
                };
                let period_min_cs = e.config.period_min_cs;
                let damping_min_cs = e.config.damping_min_cs;
                let Some(a) = e.subscriptions.get_mut(&id) else {
                    return Some(Err(protocol_error(
                        TagError::DataMissing,
                        "abonnement inconnu",
                    )));
                };
                if a.state.session != session {
                    return Some(Err(protocol_error(
                        TagError::AccessDenied,
                        "abonnement rattaché à une autre session",
                    )));
                }
                if let Some(p) = op.children.iter().find(|n| n.name == "periodic") {
                    let period = descendant_text(p, "period")
                        .and_then(|v| v.parse::<u32>().ok())
                        .filter(|v| *v >= period_min_cs && *v > 0);
                    let Some(period_cs) = period else {
                        return Some(Err(protocol_error(
                            TagError::BadElement,
                            "period doit respecter la période minimale configurée",
                        )));
                    };
                    a.state.kind = SimulatedSubscriptionKind::Periodic { period_cs };
                    a.next_entry =
                        now.checked_add(Duration::from_millis(u64::from(period_cs) * 10));
                    a.waiting = None;
                } else if let Some(p) = op.children.iter().find(|n| n.name == "on-change") {
                    let damping = match descendant_text(p, "dampening-period") {
                        None => Some(0),
                        Some(v) => v
                            .parse::<u32>()
                            .ok()
                            .filter(|value| *value >= damping_min_cs),
                    };
                    let Some(damping_cs) = damping else {
                        return Some(Err(protocol_error(
                            TagError::BadElement,
                            "dampening-period invalide ou inférieur au minimum configuré",
                        )));
                    };
                    a.state.kind = SimulatedSubscriptionKind::OnChange { damping_cs };
                    a.next_entry = None;
                    a.waiting = None;
                }
                if let Some(filter) = op.children.iter().find(|n| n.name == "stream-filter") {
                    a.filter = Some(filter.clone());
                }
                Some(Ok(ok()))
            }
            "delete-subscription" | "kill-subscription" => {
                let id = descendant_text(
                    op,
                    if name == "delete-subscription" {
                        "del-subscription"
                    } else {
                        "subscription-id"
                    },
                )
                .and_then(|v| v.parse::<u32>().ok());
                let Some(id) = id else {
                    return Some(Err(protocol_error(
                        TagError::BadElement,
                        "subscription-id absent ou invalide",
                    )));
                };
                if let Some(a) = e.subscriptions.remove(&id) {
                    if name == "kill-subscription"
                        && let Some(s) = e.sessions.get(&a.state.session)
                    {
                        let n = NodeXml::element(Some(NS_NOTIFICATION), "notification")
                            .with_child(NodeXml::element(
                                Some(NS_SUBSCRIBED_NOTIFICATIONS),
                                "subscription-terminated",
                            ));
                        let _ = s.tx.try_send(n.serialize());
                    }
                    Some(Ok(ok()))
                } else {
                    Some(Err(protocol_error(
                        TagError::DataMissing,
                        "abonnement inconnu",
                    )))
                }
            }
            _ => Some(Err(protocol_error(
                TagError::OperationNotSupported,
                "opération non prise en charge",
            ))),
        }
    }

    /// Signals a datastore change (after `edit-config`, `commit`, or
    /// `SimulatorHandle::replace_config`): computes the YANG patch for each affected subscription
    /// `on-change`, respecting damping. Returns the number of subscriptions affected.
    pub fn change_datastore(
        &self,
        datastore: Datastore,
        prior: &NodeXml,
        after: &NodeXml,
        now: Duration,
    ) -> usize {
        if prior == after {
            return 0;
        }
        let mut e = match self.state.lock() {
            Ok(x) => x,
            Err(_) => return 0,
        };
        let ids: Vec<u32> = e
            .subscriptions
            .iter()
            .filter_map(|(id, a)| {
                (matches!(a.state.kind, SimulatedSubscriptionKind::OnChange { .. })
                    && a.datastore == datastore)
                    .then_some(*id)
            })
            .collect();
        let mut n = 0;
        let mut immediate_items = Vec::new();
        for id in ids {
            if let Some(a) = e.subscriptions.get_mut(&id) {
                a.waiting = Some((now, after.clone()));
                n += 1;
                if matches!(
                    a.state.kind,
                    SimulatedSubscriptionKind::OnChange {
                        damping_cs: 0
                    }
                ) {
                    let session = a.state.session;
                    let msg = push_change(id, a, prior, after, now);
                    a.waiting = None;
                    immediate_items.push((session, msg));
                }
            }
        }
        for (session, msg) in immediate_items {
            if let Some(s) = e.sessions.get(&session) {
                let _ = s.tx.try_send(msg);
            }
        }
        n
    }

    /// Advances time: `push-update` periodic ones due, `push-change-update` held back by
    /// damping, `notificationComplete` of the `stopTime` reached. Returns the number of messages
    /// produced.
    pub fn tick(&self, now: Duration) -> usize {
        let mut e = match self.state.lock() {
            Ok(x) => x,
            Err(_) => return 0,
        };
        let mut sends = Vec::new();
        for a in e.subscriptions.values_mut() {
            if a.state.suspended {
                continue;
            }
            if let SimulatedSubscriptionKind::Periodic { period_cs } = a.state.kind
                && a.next_entry.is_some_and(|t| now >= t)
            {
                let p = Duration::from_millis(u64::from(period_cs) * 10);
                a.next_entry = now.checked_add(p);
                sends.push((a.state.session, push_update(now)));
                a.state.sent_all = a.state.sent_all.saturating_add(1);
            }
            if let (SimulatedSubscriptionKind::OnChange { damping_cs }, Some((t, node))) =
                (&a.state.kind, a.waiting.take())
            {
                if t.checked_add(Duration::from_millis(u64::from(*damping_cs) * 10))
                    .is_some_and(|deadline| now >= deadline)
                {
                    let prior = NodeXml::element(None, "data");
                    let msg = push_change(a.state.id, a, &prior, &node, now);
                    sends.push((a.state.session, msg));
                    a.state.sent_all += 1;
                } else {
                    a.waiting = Some((t, node));
                }
            }
        }
        let mut c = 0;
        for (s, m) in sends {
            if let Some(tx) = e.sessions.get(&s)
                && tx.tx.try_send(m).is_ok()
            {
                c += 1
            }
        }
        c
    }

    /// Injects a fault into the subscription.
    ///
    /// # Errors
    ///
    /// `UnknownSubscription`.
    pub fn inject(&self, id: u32, default_value: InjectedDefault) -> Result<(), SimulationError> {
        let mut e = self.state.lock().map_err(|_| SimulationError::ClosedChannel)?;
        let a = e
            .subscriptions
            .get_mut(&id)
            .ok_or(SimulationError::UnknownSubscription { id })?;
        a.default_value = Some(default_value);
        Ok(())
    }

    /// Suspends the subscription (`subscription-suspended` with this reason).
    ///
    /// # Errors
    ///
    /// `UnknownSubscription`.
    pub fn suspend(&self, id: u32, pattern: &str) -> Result<(), SimulationError> {
        let mut e = self.state.lock().map_err(|_| SimulationError::ClosedChannel)?;
        let session = {
            let a = e
                .subscriptions
                .get_mut(&id)
                .ok_or(SimulationError::UnknownSubscription { id })?;
            a.state.suspended = true;
            a.state.session
        };
        if let Some(s) = e.sessions.get(&session) {
            let _ =
                s.tx.try_send(notification_state("subscription-suspended", pattern));
        }
        Ok(())
    }

    /// Resumes the subscription (`subscription-resumed`, then a full `push-update`).
    ///
    /// # Errors
    ///
    /// `UnknownSubscription`.
    pub fn resume(&self, id: u32) -> Result<(), SimulationError> {
        let mut e = self.state.lock().map_err(|_| SimulationError::ClosedChannel)?;
        let session = {
            let a = e
                .subscriptions
                .get_mut(&id)
                .ok_or(SimulationError::UnknownSubscription { id })?;
            a.state.suspended = false;
            a.state.session
        };
        if let Some(s) = e.sessions.get(&session) {
            let _ = s.tx.try_send(notification_state("subscription-resumed", ""));
            let _ = s.tx.try_send(push_update(Duration::ZERO));
        }
        Ok(())
    }

    /// Terminates the subscription on the device side (`subscription-terminated` with this reason).
    ///
    /// # Errors
    ///
    /// `UnknownSubscription`.
    pub fn terminate(&self, id: u32, pattern: &str) -> Result<(), SimulationError> {
        let mut e = self.state.lock().map_err(|_| SimulationError::ClosedChannel)?;
        let a = e
            .subscriptions
            .remove(&id)
            .ok_or(SimulationError::UnknownSubscription { id })?;
        if let Some(s) = e.sessions.get(&a.state.session) {
            let _ =
                s.tx.try_send(notification_state("subscription-terminated", pattern));
        }
        Ok(())
    }

    /// Ongoing subscriptions, sorted by session then identifier.
    pub fn subscriptions(&self) -> Vec<SimulatedSubscriptionState> {
        self.state
            .lock()
            .map(|e| e.subscriptions.values().map(|a| a.state.clone()).collect())
            .unwrap_or_default()
    }

    /// Messages lost for this session (queue full).
    pub fn lost(&self, session: u32) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|e| e.sessions.get(&session).map(|s| s.lost))
            .unwrap_or(0)
    }
}

/// Writes an RFC 3339 time in UTC (`Z`, fraction with 9 digits if non-zero).
///
/// ```no_run
/// let t = nos_testkit::sim_notifications::format_time(std::time::Duration::from_secs(0));
/// assert_eq!(t, "1970-01-01T00:00:00Z");
/// ```
pub fn format_time(from_epoch: Duration) -> String {
    let days = (from_epoch.as_secs() / 86400) as i64;
    let sec = from_epoch.as_secs() % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    let h = sec / 3600;
    let min = (sec % 3600) / 60;
    let s = sec % 60;
    let ns = from_epoch.subsec_nanos();
    if ns == 0 {
        format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
    } else {
        format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{ns:09}Z")
    }
}

/// `<notification>` envelope (RFC 5277 §4) with `<eventTime>` and the content.
///
/// ```no_run
/// use nos_testkit::sim_store::NodeXml;
/// let n = nos_testkit::sim_notifications::notification_xml(std::time::Duration::ZERO, NodeXml::element(None, "e"));
/// assert_eq!(n.name, "notification");
/// ```
pub fn notification_xml(time: Duration, content: NodeXml) -> NodeXml {
    NodeXml::element(Some(NS_NOTIFICATION), "notification")
        .with_child(
            NodeXml::element(Some(NS_NOTIFICATION), "eventTime")
                .with_text(&format_time(time)),
        )
        .with_child(content)
}

fn descendant_text<'a>(n: &'a NodeXml, name: &str) -> Option<&'a str> {
    if n.name == name {
        return n.text.as_deref();
    }
    n.children.iter().find_map(|e| descendant_text(e, name))
}
fn filter_matches(f: Option<&NodeXml>, content: &NodeXml) -> bool {
    f.is_none_or(|x| x.children.is_empty() || x.children.iter().any(|c| c.name == content.name))
}
fn parse_time(s: &str) -> Option<Duration> {
    let parts = s.strip_suffix('Z')?;
    let (date, time) = parts.split_once('T')?;
    let mut d = date.split('-');
    let y: i64 = d.next()?.parse().ok()?;
    let m: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let mut t = time.split(':');
    let h: u64 = t.next()?.parse().ok()?;
    let mid: u64 = t.next()?.parse().ok()?;
    let sec = t.next()?;
    let (ss, frac) = sec.split_once('.').unwrap_or((sec, ""));
    let s: u64 = ss.parse().ok()?;
    if h >= 24 || mid >= 60 || s >= 60 || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let days = days_civil(y, m, day);
    let seconds = h
        .checked_mul(3600)?
        .checked_add(mid.checked_mul(60)?)?
        .checked_add(s)?;
    let base = days
        .checked_mul(86400)?
        .checked_add(i64::try_from(seconds).ok()?)?;
    let nanos = if frac.is_empty() {
        0
    } else {
        frac.parse::<u32>()
            .ok()?
            .checked_mul(10u32.checked_pow((9 - frac.len()) as u32)?)?
    };
    Some(Duration::new(base.max(0) as u64, nanos))
}
fn days_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}
fn push_update(t: Duration) -> String {
    NodeXml::element(Some(NS_NOTIFICATION), "notification")
        .with_child(
            NodeXml::element(Some(NS_YANG_PUSH), "push-update").with_child(
                NodeXml::element(Some(NS_YANG_PUSH), "timestamp").with_text(&format_time(t)),
            ),
        )
        .serialize()
}
fn notification_state(n: &str, m: &str) -> String {
    NodeXml::element(Some(NS_NOTIFICATION), "notification")
        .with_child(
            NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), n).with_child(
                NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "reason").with_text(m),
            ),
        )
        .serialize()
}
fn push_change(
    id: u32,
    a: &mut Subscription,
    _before: &NodeXml,
    after: &NodeXml,
    t: Duration,
) -> String {
    let mut patch = NodeXml::element(Some(NS_YANG_PATCH), "yang-patch").with_child(
        NodeXml::element(Some(NS_YANG_PATCH), "patch-id")
            .with_text(&a.state.next_patch.to_string()),
    );
    a.state.next_patch = a.state.next_patch.saturating_add(1);
    patch.children.push(
        NodeXml::element(Some(NS_YANG_PATCH), "edit")
            .with_child(
                NodeXml::element(Some(NS_YANG_PATCH), "edit-id").with_text(&id.to_string()),
            )
            .with_child(NodeXml::element(Some(NS_YANG_PATCH), "operation").with_text("replace"))
            .with_child(NodeXml::element(Some(NS_YANG_PATCH), "target").with_text("/"))
            .with_child(after.clone()),
    );
    NodeXml::element(Some(NS_NOTIFICATION), "notification")
        .with_child(
            NodeXml::element(Some(NS_YANG_PUSH), "push-change-update")
                .with_child(
                    NodeXml::element(Some(NS_YANG_PUSH), "id").with_text(&id.to_string()),
                )
                .with_child(
                    NodeXml::element(Some(NS_YANG_PUSH), "timestamp")
                        .with_text(&format_time(t)),
                )
                .with_child(patch),
        )
        .serialize()
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: RFC5277-3.4-MUST-1
    #[test]
    fn history_evicts_old_events() {
        let mut c = ConfigSimulatedNotifications::by_default();
        c.replay_size = 2;
        let sim = SimNotifications::new(c).unwrap_or_else(|e| panic!("configuration: {e}"));
        for name in ["un", "deux", "trois"] {
            let n = SimulatedNotification {
                flow: "NETCONF".into(),
                time: Some(Duration::from_secs(1)),
                content: NodeXml::element(Some("urn:test"), name),
            };
            let _ = sim.emit(n);
        }
        let mut rx = sim.open_session(8);
        let rpc = NodeXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc").with_child(
            NodeXml::element(Some(NS_NOTIFICATION), "create-subscription")
                .with_child(NodeXml::element(None, "stream").with_text("NETCONF"))
                .with_child(
                    NodeXml::element(None, "startTime").with_text("1970-01-01T00:00:00Z"),
                ),
        );
        assert!(
            sim.process_rpc(8, &rpc, true, Duration::from_secs(2))
                .is_some_and(|r| r.is_ok())
        );
        let a = rx.try_recv().unwrap_or_default();
        let b = rx.try_recv().unwrap_or_default();
        let end = rx.try_recv().unwrap_or_default();
        assert!(!a.contains("un") && b.contains("trois") && end.contains("replayComplete"));
    }

    // exigence: RFC5277-3.4-MUST-1
    #[test]
    fn date_epoch_is_formatted_utc() {
        assert_eq!(format_time(Duration::ZERO), "1970-01-01T00:00:00Z");
    }

    // exigence: RFC8641-3.6-MUST-1
    #[test]
    fn period_periodic_null_is_rejected() {
        let sim = SimNotifications::new(ConfigSimulatedNotifications::by_default())
            .unwrap_or_else(|e| panic!("configuration: {e}"));
        let _rx = sim.open_session(9);
        let rpc = NodeXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc").with_child(
            NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "establish-subscription")
                .with_child(
                    NodeXml::element(Some(NS_YANG_PUSH), "periodic").with_child(
                        NodeXml::element(Some(NS_YANG_PUSH), "period").with_text("0"),
                    ),
                ),
        );
        let outcome = sim.process_rpc(9, &rpc, true, Duration::ZERO);
        assert!(outcome.is_some_and(|r| r.is_err()));
        assert!(sim.subscriptions().is_empty());
    }

    // exigence: RFC8641-3.6-MUST-1
    #[test]
    fn tick_far_in_time_does_not_traverse_each_missed_period() {
        let sim = SimNotifications::new(ConfigSimulatedNotifications::by_default())
            .unwrap_or_else(|e| panic!("configuration: {e}"));
        let mut rx = sim.open_session(10);
        let rpc = NodeXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc").with_child(
            NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "establish-subscription")
                .with_child(
                    NodeXml::element(Some(NS_YANG_PUSH), "periodic").with_child(
                        NodeXml::element(Some(NS_YANG_PUSH), "period").with_text("10"),
                    ),
                ),
        );
        assert!(
            sim.process_rpc(10, &rpc, true, Duration::ZERO)
                .is_some_and(|r| r.is_ok())
        );
        assert_eq!(sim.tick(Duration::MAX), 1);
        assert!(rx.try_recv().is_ok());
    }

    // exigence: RFC8639-2.4.6-MUST-1
    #[test]
    fn modification_subscription_changes_type_on_owner_session() {
        let sim = SimNotifications::new(ConfigSimulatedNotifications::by_default())
            .unwrap_or_else(|e| panic!("configuration: {e}"));
        let _rx = sim.open_session(11);
        let establish =
            NodeXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc").with_child(
                NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "establish-subscription"),
            );
        assert!(
            sim.process_rpc(11, &establish, true, Duration::ZERO)
                .is_some_and(|r| r.is_ok())
        );
        let id = sim.subscriptions()[0].id;
        let modify = NodeXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc")
            .with_child(
                NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "modify-subscription")
                    .with_child(
                        NodeXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "subscription-id")
                            .with_text(&id.to_string()),
                    )
                    .with_child(
                        NodeXml::element(Some(NS_YANG_PUSH), "periodic").with_child(
                            NodeXml::element(Some(NS_YANG_PUSH), "period").with_text("20"),
                        ),
                    ),
            );
        assert!(
            sim.process_rpc(11, &modify, true, Duration::ZERO)
                .is_some_and(|r| r.is_ok())
        );
        assert_eq!(
            sim.subscriptions()[0].kind,
            SimulatedSubscriptionKind::Periodic { period_cs: 20 }
        );
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn measure_archive_on_history_near_its_limit() {
        use std::time::Instant;

        let mut config = ConfigSimulatedNotifications::by_default();
        config.replay_per_flow_max_bytes = 16 * 1024 * 1024;
        let sim =
            SimNotifications::new(config).unwrap_or_else(|e| panic!("configuration: {e}"));
        let notifications: Vec<_> = (0..18_u64)
            .map(|index| {
                let mut value = String::with_capacity(1_000_000);
                let mut seed = index.wrapping_add(1);
                for _ in 0..1_000_000 {
                    seed = seed
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1);
                    value.push(char::from(b'a' + ((seed >> 32) % 26) as u8));
                }
                SimulatedNotification {
                    flow: "NETCONF".into(),
                    time: Some(Duration::from_secs(index)),
                    content: NodeXml::element(Some("urn:test:notification"), "sample")
                        .with_text(&value),
                }
            })
            .collect();
        let start = Instant::now();
        for notification in notifications {
            assert!(matches!(
                sim.emit(notification),
                Err(SimulationError::AbsentSession { .. })
            ));
        }
        let duration = start.elapsed();
        let e = sim
            .state
            .lock()
            .unwrap_or_else(|_| panic!("verrou indisponible"));
        let guards = e.history_log.get("NETCONF").map_or(0, VecDeque::len);
        let bytes = e
            .history_bytes
            .get("NETCONF")
            .copied()
            .unwrap_or_default();
        assert!(bytes <= 16 * 1024 * 1024);
        assert!(guards > 0 && guards < 18);
        println!(
            "mesure WP724: 18 notifications de 1 000 000 octets, {guards} conservées ({bytes} octets), {duration:?}"
        );
    }
}
