//! North notification stream, bounded replay and isolated subscriptions (WP703).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, RwLock};

pub use crate::errors::NorthFlowError;

/// Default maximum limit of the replay buffer, in events.
pub const REPLAY_EVENTS_MAX: usize = 10_000;
/// Default maximum limit of the event payload, in bytes.
pub const EVENT_SIZE_MAX: usize = 1024 * 1024;
/// Maximum limit of the complete encoded notification.
pub const COMPLETE_NOTIFICATION_SIZE_MAX: usize = 1024 * 1024;
/// Total bound of the replay buffer, independent of the number of subscribers.
pub const REPLAY_BUFFER_SIZE_MAX: usize = 64 * 1024 * 1024;
/// Strict limit of payload queued per subscriber, before copying.
pub const SUBSCRIBER_QUEUE_SIZE_MAX: usize = 2 * 1024 * 1024;
/// Aggregate strict payload budget of all subscriber queues.
pub const SUBSCRIBER_QUEUES_SIZE_MAX: usize = 64 * 1024 * 1024;
/// Maximum bound of all subscription delays, in seconds.
pub const SUBSCRIPTION_MAX_SECONDS: u64 = 7 * 24 * 60 * 60;

/// UTC instant of a northbound event, in nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NorthboundDateTime(pub i64);

/// Validates the queue payloads before copy/allocation and returns the new counters.
pub fn verify_subscriber_queue_budget(
    subscriber_bytes: usize,
    global_bytes: usize,
    event_size: usize,
) -> Result<(usize, usize), NorthFlowError> {
    let new_subscriber = subscriber_bytes
        .checked_add(event_size)
        .ok_or(NorthFlowError::FullBuffer)?;
    let new_global = global_bytes
        .checked_add(event_size)
        .ok_or(NorthFlowError::FullBuffer)?;
    if new_subscriber > SUBSCRIBER_QUEUE_SIZE_MAX || new_global > SUBSCRIBER_QUEUES_SIZE_MAX {
        return Err(NorthFlowError::FullBuffer);
    }
    Ok((new_subscriber, new_global))
}

/// Northbound notification, serializable without direct dependency on `nos-connect`.
#[derive(Clone, PartialEq, Eq)]
pub struct NorthboundNotification {
    /// Origin stream.
    pub flow: String,
    /// Name of the YANG module that owns the event.
    pub module: String,
    /// Origin time.
    pub event_time: NorthboundDateTime,
    /// Namespace of the element.
    pub namespace_names: Option<String>,
    /// Name of the element.
    pub name: String,
    /// XML payload bounded before decoding and dissemination.
    pub content: Vec<u8>,
    /// Logical format of the payload already serialized according to the YANG schema.
    pub encoding: NorthboundNotificationEncoding,
}

/// Encoding requested or delivered by a subscription protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NorthboundNotificationEncoding {
    /// XML according to the NETCONF notification schema.
    Xml,
    /// JSON according to the module name and notification schema.
    Json,
}

/// Selection filter, transportable without shell interpretation.
#[derive(Clone, PartialEq, Eq)]
pub enum NorthNotificationFilter {
    /// XML subtree filter, limited to 16 KiB.
    XmlSubtree(Vec<u8>),
    /// XPath expression already bounded to 16 KiB.
    XPath(String),
    /// No application filter.
    NoneValue,
}

impl std::fmt::Debug for NorthNotificationFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FiltreNotificationNord([expurgé])")
    }
}

/// Request common to NETCONF and RESTCONF subscriptions.
#[derive(Clone, PartialEq, Eq)]
pub struct NorthboundSubscribeRequest {
    /// Targeted public stream, `NETCONF` by default for RFC 5277.
    pub flow: NorthEventsFlow,
    /// Content filter.
    pub filter: NorthNotificationFilter,
    /// Time cursor provided by `start-time` (RFC 8639) or `startTime` (RFC 5277).
    pub since: Option<NorthboundDateTime>,
    /// Time end; RFC 8639 excludes events at this bound.
    pub up_to: Option<NorthboundDateTime>,
    /// Output encoding.
    pub encoding: NorthboundNotificationEncoding,
    /// Output queue capacity, between 1 and 10 000.
    pub capability_queue: usize,
    /// Protocol and lifecycle operations.
    pub protocole: NorthSubscriptionProtocol,
}

impl std::fmt::Debug for NorthboundSubscribeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemandeSouscriptionNord")
            .field("flux", &"[expurgé]")
            .field("filtre", &"[expurgé]")
            .field("dates", &"[expurgées]")
            .field("encodage", &self.encoding)
            .field("capacite_file", &self.capability_queue)
            .field("protocole", &self.protocole)
            .finish()
    }
}

/// Observable event on a subscription stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NorthDeliveryEvent {
    /// Business event after NACM filtering and requested encoding.
    Notification(NorthEvent),
    /// Immediate end of the replay, after the positive creation reply.
    ReplayTerminated,
    /// `stop-time` reached; the subscription is then terminated.
    TerminatedNotification,
    /// RFC 8639 state change, neither filterable nor removable by the business filter.
    ChangeState(NorthSubscriptionState),
}

/// Outcome of a publication, including filtered events or terminated subscriptions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NorthboundPublicationResult {
    /// Notifications queued after NACM authorization.
    pub queued_updates: usize,
    /// Recipients excluded by the business filter.
    pub filtered_ones: usize,
    /// Subscriptions stopped after loss of authorization.
    pub terminated_items: usize,
}

/// Lifecycle state sent to RFC 8639 clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NorthSubscriptionState {
    /// Subscription created.
    Started,
    /// Filter or interval modified.
    Altered,
    /// Subscription stopped by the server.
    Terminated,
}

/// Protocol variant for a creation or modification request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NorthSubscriptionProtocol {
    /// `create-subscription` RFC 5277; only one subscription per session.
    Netconf5277,
    /// `establish-subscription` or `modify-subscription` RFC 8639.
    Netconf8639,
    /// RESTCONF SSE; requires the common identity authenticated over TLS.
    RestconfSse,
}

impl std::fmt::Debug for NorthboundNotification {
    /// Does not reveal the notification body.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationNord")
            .field("metadonnees", &"[expurgées]")
            .field("heure_evenement", &"[expurgée]")
            .field("taille", &self.content.len())
            .finish()
    }
}

/// Stream published by the northbound server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NorthEventsFlow {
    /// Standard NETCONF notifications stream.
    Netconf,
    /// Server alarms stream.
    Alarms,
    /// Stream of authorized audit entries.
    Audit,
}

/// Northbound event with a stable identifier for SSE resumption.
#[derive(Clone, PartialEq, Eq)]
pub struct NorthEvent {
    /// Strictly increasing identifier in the stream.
    pub id: u64,
    /// Stream name.
    pub flow: NorthEventsFlow,
    /// UTC timestamp of the event.
    pub time: NorthboundDateTime,
    /// XML notification to be filtered individually by NACM.
    pub notification: NorthboundNotification,
}

/// Outcome of a replay, with possible revision of the RFC 8639 cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NorthboundReplayResult {
    /// Events of the requested protocol window.
    pub events: Vec<NorthEvent>,
    /// Effective bound announced in `replay-start-time-revision` if the start has been purged.
    pub replay_start_time_revision: Option<NorthboundDateTime>,
}

impl std::fmt::Debug for NorthEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvenementNord")
            .field("identifiant", &"[expurgé]")
            .field("flux", &self.flow)
            .field("heure", &"[expurgée]")
            .field("notification", &self.notification)
            .finish()
    }
}

/// Authenticated and frozen identity of a northbound client.
#[derive(Clone, PartialEq, Eq)]
pub struct NorthboundSession {
    /// Opaque session identifier.
    pub identifier: String,
    /// NACM session captured at the start of the request.
    pub nacm: crate::nacm::SessionNacm,
    /// Encrypted transport or local recovery socket.
    pub transport_secured: bool,
}

impl std::fmt::Debug for NorthboundSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionNord")
            .field("identifiant", &"[expurgé]")
            .field("nacm", &self.nacm)
            .field("transport_securise", &self.transport_secured)
            .finish()
    }
}

/// Opaque northbound subscription identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubscriptionIdentifier(pub u64);

/// Subscription held by a northbound session.
#[derive(Clone, PartialEq, Eq)]
pub struct NorthboundSubscription {
    /// Identifier assigned by the manager.
    pub identifier: SubscriptionIdentifier,
    /// Owning session.
    pub session: String,
    /// Retained filter.
    pub filter: NorthboundSubscribeRequest,
}

impl std::fmt::Debug for NorthboundSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbonnementNord")
            .field("identifiant", &self.identifier)
            .field("session", &"[expurgée]")
            .field("demande", &"[expurgée]")
            .finish()
    }
}

/// FIFO replay buffer bounded by number of events and by bytes.
#[derive(Debug, Clone)]
pub struct NorthboundReplayBuffer {
    capability: usize,
    max_bytes: usize,
    bytes: usize,
    /// Last purged instant, usable as the RFC 8639 revision watermark.
    age: Option<NorthboundDateTime>,
    events: VecDeque<NorthEvent>,
}

impl NorthboundReplayBuffer {
    /// Creates a buffer with bounds validated before any reservation.
    pub fn new(capability: usize, max_bytes: usize) -> Result<Self, NorthFlowError> {
        if capability == 0
            || capability > REPLAY_EVENTS_MAX
            || max_bytes == 0
            || max_bytes > REPLAY_BUFFER_SIZE_MAX
        {
            return Err(NorthFlowError::AbsentCapability);
        }
        Ok(Self {
            capability,
            max_bytes,
            bytes: 0,
            age: None,
            events: VecDeque::new(),
        })
    }

    /// Adds an event; the oldest entries are purged before overflow.
    pub fn add(&mut self, event: NorthEvent) -> Result<(), NorthFlowError> {
        let size = event.notification.content.len();
        if size > EVENT_SIZE_MAX || size > self.max_bytes {
            return Err(NorthFlowError::FullBuffer);
        }
        if self
            .events
            .back()
            .is_some_and(|last| event.id <= last.id)
        {
            return Err(NorthFlowError::Encoding);
        }
        while self.events.len() >= self.capability
            || self.bytes.saturating_add(size) > self.max_bytes
        {
            if let Some(old) = self.events.pop_front() {
                self.age = Some(old.time);
                self.bytes = self
                    .bytes
                    .saturating_sub(old.notification.content.len());
            } else {
                return Err(NorthFlowError::FullBuffer);
            }
        }
        self.bytes += size;
        self.events.push_back(event);
        Ok(())
    }

    /// Returns the events from the instant, inclusive (RFC 5277 / RESTCONF SSE).
    /// RFC 8639 must use `replay` for its strict bounds.
    pub fn since(&self, since: NorthboundDateTime) -> Result<Vec<NorthEvent>, NorthFlowError> {
        if self.events.front().is_some_and(|e| since < e.time) {
            return Err(NorthFlowError::ReplayUnavailable);
        }
        Ok(self
            .events
            .iter()
            .filter(|e| e.time >= since)
            .cloned()
            .collect())
    }

    /// Selects a window according to the protocol, with RFC 8639 strict bounds.
    pub fn window(
        &self,
        protocole: NorthSubscriptionProtocol,
        since: Option<NorthboundDateTime>,
        up_to: Option<NorthboundDateTime>,
    ) -> Result<Vec<NorthEvent>, NorthFlowError> {
        Ok(self.replay(protocole, since, up_to)?.events)
    }

    /// Replays a window and provides the RFC 8639 revision if the requested start has been purged.
    pub fn replay(
        &self,
        protocole: NorthSubscriptionProtocol,
        since: Option<NorthboundDateTime>,
        up_to: Option<NorthboundDateTime>,
    ) -> Result<NorthboundReplayResult, NorthFlowError> {
        if let (Some(start), Some(end)) = (since, up_to)
            && end <= start
        {
            return Err(NorthFlowError::InvalidRequest);
        }
        let mut revision = None;
        let effective_start = if let Some(start) = since {
            if let Some(plus_ancien) = self.events.front() {
                if start < plus_ancien.time {
                    if protocole == NorthSubscriptionProtocol::Netconf8639 {
                        let Some(watermark) = self.age else {
                            return Err(NorthFlowError::ReplayUnavailable);
                        };
                        revision = Some(watermark);
                        revision
                    } else {
                        return Err(NorthFlowError::ReplayUnavailable);
                    }
                } else {
                    Some(start)
                }
            } else {
                return Err(NorthFlowError::ReplayUnavailable);
            }
        } else {
            None
        };
        let strict = protocole == NorthSubscriptionProtocol::Netconf8639;
        let events = self
            .events
            .iter()
            .filter(|event| {
                let after_start = effective_start.is_none_or(|start| {
                    if strict {
                        event.time > effective_start.unwrap_or(start)
                    } else {
                        event.time >= start
                    }
                });
                let before_end = up_to.is_none_or(|end| event.time < end);
                after_start && before_end
            })
            .cloned()
            .collect();
        Ok(NorthboundReplayResult {
            events,
            replay_start_time_revision: revision,
        })
    }

    /// Number of events currently retained.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Indicates whether the buffer contains no event.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// Manager of northbound subscriptions, with bounded queues per session.
#[derive(Debug)]
pub struct NorthSubscriptionManager {
    next: u64,
    subscriptions: Vec<InternalSubscriber>,
    buffer: Mutex<NorthboundReplayBuffer>,
    reserved_bytes: AtomicUsize,
    engine_nacm: Option<Arc<RwLock<crate::nacm::NacmEngine>>>,
}

#[derive(Debug)]
struct InternalSubscriber {
    subscription: NorthboundSubscription,
    session: NorthboundSession,
    emitter: Mutex<Option<SyncSender<NorthDeliveryEvent>>>,
    reserve: usize,
}

impl Default for NorthSubscriptionManager {
    fn default() -> Self {
        match engine_nacm_default() {
            Ok(engine) => Self::with_nacm_engine(Arc::new(RwLock::new(engine))),
            Err(_) => Self::new(None),
        }
    }
}

impl NorthSubscriptionManager {
    fn new(engine_nacm: Option<Arc<RwLock<crate::nacm::NacmEngine>>>) -> Self {
        Self {
            next: 0,
            subscriptions: Vec::new(),
            buffer: Mutex::new(NorthboundReplayBuffer {
                capability: REPLAY_EVENTS_MAX,
                max_bytes: REPLAY_BUFFER_SIZE_MAX,
                bytes: 0,
                age: None,
                events: VecDeque::new(),
            }),
            reserved_bytes: AtomicUsize::new(0),
            engine_nacm,
        }
    }

    /// Builds the manager with the NACM engine shared with rule reloading.
    pub(crate) fn with_nacm_engine(engine: Arc<RwLock<crate::nacm::NacmEngine>>) -> Self {
        Self::new(Some(engine))
    }

    /// Next monotonic identifier, or `None` if the identifier space is exhausted.
    pub fn next_identifier(&self) -> Option<SubscriptionIdentifier> {
        self.next.checked_add(1).map(SubscriptionIdentifier)
    }

    /// Creates an authenticated subscription; the identity must use TLS/SSH or local recovery.
    pub fn subscribe(
        &mut self,
        session: NorthboundSession,
        request: NorthboundSubscribeRequest,
    ) -> Result<(NorthboundSubscription, Receiver<NorthDeliveryEvent>), NorthFlowError> {
        verify_request(&session, &request)?;
        let mut index = 0;
        while index < self.subscriptions.len() {
            let terminated = self.subscriptions[index]
                .emitter
                .lock()
                .is_ok_and(|emitter| emitter.is_none());
            if terminated {
                self.subscriptions.remove(index);
            } else {
                index += 1;
            }
        }
        if self.subscriptions.iter().any(|a| {
            a.session.identifier == session.identifier
                && request.protocole == NorthSubscriptionProtocol::Netconf5277
        }) {
            return Err(NorthFlowError::InvalidRequest);
        }
        let capability = request
            .capability_queue
            .min(SUBSCRIBER_QUEUE_SIZE_MAX / COMPLETE_NOTIFICATION_SIZE_MAX);
        let reserved_unit = capability
            .checked_mul(COMPLETE_NOTIFICATION_SIZE_MAX)
            .ok_or(NorthFlowError::FullBuffer)?;
        let reserved_total = self
            .reserved_bytes
            .load(Ordering::Acquire)
            .checked_add(reserved_unit)
            .ok_or(NorthFlowError::FullBuffer)?;
        if reserved_total > SUBSCRIBER_QUEUES_SIZE_MAX {
            return Err(NorthFlowError::FullBuffer);
        }
        let identifier = self
            .next
            .checked_add(1)
            .ok_or(NorthFlowError::AbsentCapability)?;
        let (emitter, receiver) = sync_channel(capability);
        let subscription = NorthboundSubscription {
            identifier: SubscriptionIdentifier(identifier),
            session: session.identifier.clone(),
            filter: request.clone(),
        };
        if let Some(start) = request.since {
            let buffer = self
                .buffer
                .lock()
                .map_err(|_| NorthFlowError::Unavailable)?;
            let events = if buffer.is_empty()
                && request.protocole == NorthSubscriptionProtocol::RestconfSse
            {
                Vec::new()
            } else {
                buffer
                    .replay(request.protocole, Some(start), request.up_to)?
                    .events
            };
            drop(buffer);
            for event in events {
                if !filter_matches(&request.filter, &event.notification) {
                    continue;
                }
                emitter
                    .try_send(NorthDeliveryEvent::Notification(event))
                    .map_err(|_| NorthFlowError::FullBuffer)?;
            }
            if request.protocole != NorthSubscriptionProtocol::RestconfSse {
                emitter
                    .try_send(NorthDeliveryEvent::ReplayTerminated)
                    .map_err(|_| NorthFlowError::FullBuffer)?;
            }
        }
        self.next = identifier;
        self.reserved_bytes
            .store(reserved_total, Ordering::Release);
        self.subscriptions.push(InternalSubscriber {
            subscription: subscription.clone(),
            session,
            emitter: Mutex::new(Some(emitter)),
            reserve: reserved_unit,
        });
        Ok((subscription, receiver))
    }

    /// Publishes an event with individual NACM filtering and an explicit outcome, without silent loss.
    pub fn publish(
        &self,
        event: NorthEvent,
    ) -> Result<NorthboundPublicationResult, NorthFlowError> {
        verify_notification(&event)?;
        if event.notification.flow != flow_name(event.flow) {
            return Err(NorthFlowError::UnknownFlow);
        }
        self.buffer
            .lock()
            .map_err(|_| NorthFlowError::Unavailable)?
            .add(event.clone())?;
        let Some(engine) = &self.engine_nacm else {
            return Err(NorthFlowError::AccessDenied);
        };
        let Ok(engine) = engine.read() else {
            return Err(NorthFlowError::AccessDenied);
        };
        let mut summary = NorthboundPublicationResult::default();
        for subscriber in &self.subscriptions {
            if subscriber.subscription.filter.flow != event.flow {
                continue;
            }
            if !filter_matches(&subscriber.subscription.filter.filter, &event.notification) {
                summary.filtered_ones = summary.filtered_ones.saturating_add(1);
                continue;
            }
            if !matches!(
                engine.authorize_notification(&subscriber.session.nacm, &event.notification),
                Ok(crate::nacm::DecisionNacm::Permitted)
            ) {
                summary.terminated_items = summary.terminated_items.saturating_add(1);
                if let Ok(mut channel) = subscriber.emitter.lock()
                    && let Some(emitter) = channel.take()
                {
                    let _ = emitter.try_send(NorthDeliveryEvent::ChangeState(
                        NorthSubscriptionState::Terminated,
                    ));
                    self.reserved_bytes
                        .fetch_sub(subscriber.reserve, Ordering::AcqRel);
                }
                continue;
            }
            let delivery = NorthDeliveryEvent::Notification(event.clone());
            let Ok(mut channel) = subscriber.emitter.lock() else {
                summary.terminated_items = summary.terminated_items.saturating_add(1);
                continue;
            };
            let Some(emitter) = channel.as_ref() else {
                continue;
            };
            match emitter.try_send(delivery) {
                Ok(()) => summary.queued_updates = summary.queued_updates.saturating_add(1),
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    summary.terminated_items = summary.terminated_items.saturating_add(1);
                    channel.take();
                    self.reserved_bytes
                        .fetch_sub(subscriber.reserve, Ordering::AcqRel);
                }
            }
        }
        Ok(summary)
    }

    /// Deletes the subscription belonging to the authenticated session.
    pub fn delete(
        &mut self,
        identifier: SubscriptionIdentifier,
        session: NorthboundSession,
    ) -> Result<(), NorthFlowError> {
        let Some(index) = self
            .subscriptions
            .iter()
            .position(|a| a.subscription.identifier == identifier)
        else {
            return Err(NorthFlowError::UnknownSubscription);
        };
        if self.subscriptions[index].session.identifier != session.identifier {
            return Err(NorthFlowError::AccessDenied);
        }
        let subscriber = self.subscriptions.remove(index);
        if let Ok(mut emitter) = subscriber.emitter.lock()
            && emitter.take().is_some()
        {
            self.reserved_bytes
                .fetch_sub(subscriber.reserve, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Modifies an RFC 8639 subscription; no filtered event precedes the RPC reply.
    pub fn modify(
        &mut self,
        identifier: SubscriptionIdentifier,
        session: &NorthboundSession,
        filter: NorthboundSubscribeRequest,
    ) -> Result<NorthboundSubscription, NorthFlowError> {
        verify_request(session, &filter)?;
        let Some(subscriber) = self
            .subscriptions
            .iter_mut()
            .find(|a| a.subscription.identifier == identifier)
        else {
            return Err(NorthFlowError::UnknownSubscription);
        };
        if subscriber.session.identifier != session.identifier {
            return Err(NorthFlowError::AccessDenied);
        }
        if filter.protocole != NorthSubscriptionProtocol::Netconf8639 {
            return Err(NorthFlowError::InvalidRequest);
        }
        let event = NorthDeliveryEvent::ChangeState(NorthSubscriptionState::Altered);
        if subscriber
            .emitter
            .lock()
            .ok()
            .and_then(|emitter| emitter.as_ref()?.try_send(event).ok())
            .is_none()
        {
            return Err(NorthFlowError::FullBuffer);
        }
        subscriber.subscription.filter = filter;
        Ok(subscriber.subscription.clone())
    }

    /// Terminates a subscription; no event follows the positive return.
    pub fn terminate(
        &mut self,
        identifier: SubscriptionIdentifier,
        session: &NorthboundSession,
    ) -> Result<(), NorthFlowError> {
        self.delete(identifier, session.clone())
    }

    /// Terminates a subscription through an administrative action, with a state marker.
    pub fn kill(&mut self, identifier: SubscriptionIdentifier) -> Result<(), NorthFlowError> {
        let Some(index) = self
            .subscriptions
            .iter()
            .position(|a| a.subscription.identifier == identifier)
        else {
            return Err(NorthFlowError::UnknownSubscription);
        };
        let subscriber = self.subscriptions.remove(index);
        if let Ok(mut emitter) = subscriber.emitter.lock()
            && let Some(emitter) = emitter.take()
        {
            let _ = emitter.try_send(NorthDeliveryEvent::ChangeState(
                NorthSubscriptionState::Terminated,
            ));
            self.reserved_bytes
                .fetch_sub(subscriber.reserve, Ordering::AcqRel);
        }
        Ok(())
    }
}

fn verify_request(
    session: &NorthboundSession,
    request: &NorthboundSubscribeRequest,
) -> Result<(), NorthFlowError> {
    if session.identifier.is_empty()
        || session.identifier.len() > 16 * 1024
        || session.nacm.user.len() > 16 * 1024
        || request.capability_queue == 0
        || request.capability_queue > 4096
        || request
            .since
            .zip(request.up_to)
            .is_some_and(|(start, end)| end <= start)
    {
        return Err(NorthFlowError::InvalidRequest);
    }
    if request.protocole == NorthSubscriptionProtocol::RestconfSse && !session.transport_secured {
        return Err(NorthFlowError::AccessDenied);
    }
    match &request.filter {
        NorthNotificationFilter::XmlSubtree(v) if v.len() > 16 * 1024 => {
            Err(NorthFlowError::InvalidRequest)
        }
        NorthNotificationFilter::XPath(v) if v.len() > 16 * 1024 => {
            Err(NorthFlowError::InvalidRequest)
        }
        _ => Ok(()),
    }
}

fn verify_notification(event: &NorthEvent) -> Result<(), NorthFlowError> {
    let n = &event.notification;
    if n.content.is_empty()
        || n.content.len() > COMPLETE_NOTIFICATION_SIZE_MAX
        || n.flow.len() > 256
        || n.module.len() > 16 * 1024
        || n.name.len() > 16 * 1024
        || n.namespace_names.as_ref().is_some_and(|v| v.len() > 16 * 1024)
    {
        return Err(NorthFlowError::FullBuffer);
    }
    Ok(())
}

fn flow_name(flow: NorthEventsFlow) -> &'static str {
    match flow {
        NorthEventsFlow::Netconf => "NETCONF",
        NorthEventsFlow::Alarms => "alarmes",
        NorthEventsFlow::Audit => "audit",
    }
}

fn filter_matches(filter: &NorthNotificationFilter, notification: &NorthboundNotification) -> bool {
    match filter {
        NorthNotificationFilter::NoneValue => true,
        NorthNotificationFilter::XmlSubtree(v) => std::str::from_utf8(&notification.content)
            .ok()
            .zip(std::str::from_utf8(v).ok())
            .is_some_and(|(content, pattern)| content.contains(pattern.trim())),
        NorthNotificationFilter::XPath(v) => {
            let target = v.rsplit('/').find(|s| !s.is_empty()).unwrap_or(v);
            std::str::from_utf8(&notification.content)
                .ok()
                .is_some_and(|c| c.contains(target))
        }
    }
}

fn engine_nacm_default() -> Result<crate::nacm::NacmEngine, crate::nacm::NacmError> {
    crate::nacm::NacmEngine::do_load(
        crate::nacm::RulesInForce {
            generation: 1,
            active: false,
            operational_configuration: true,
            active_external_groups: false,
            exec_default: crate::nacm::DecisionNacm::Refused,
            reading_default: crate::nacm::DecisionNacm::Refused,
            default_write: crate::nacm::DecisionNacm::Refused,
            lists: Vec::new(),
        },
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        NorthboundDateTime, REPLAY_EVENTS_MAX, NorthboundNotificationEncoding, NorthFlowError,
        NorthEvent, NorthEventsFlow, NorthSubscriptionManager, NorthboundNotification,
        NorthSubscriptionProtocol, SUBSCRIBER_QUEUE_SIZE_MAX, SUBSCRIBER_QUEUES_SIZE_MAX,
        REPLAY_BUFFER_SIZE_MAX, NorthboundReplayBuffer, engine_nacm_default, verify_subscriber_queue_budget,
    };
    use std::sync::{Arc, RwLock};

    fn event(id: u64, time: i64) -> NorthEvent {
        NorthEvent {
            id,
            flow: NorthEventsFlow::Netconf,
            time: NorthboundDateTime(time),
            notification: NorthboundNotification {
                flow: "NETCONF".to_owned(),
                module: "test".to_owned(),
                event_time: NorthboundDateTime(time),
                namespace_names: None,
                name: "event".to_owned(),
                content: vec![b'x'],
                encoding: NorthboundNotificationEncoding::Xml,
            },
        }
    }

    fn session_test() -> super::NorthboundSession {
        super::NorthboundSession {
            identifier: "session-test".to_owned(),
            nacm: crate::nacm::SessionNacm::authenticated("operateur-test".to_owned(), Vec::new()),
            transport_secured: true,
        }
    }

    fn request_test(protocole: NorthSubscriptionProtocol) -> super::NorthboundSubscribeRequest {
        super::NorthboundSubscribeRequest {
            flow: NorthEventsFlow::Netconf,
            filter: super::NorthNotificationFilter::NoneValue,
            since: None,
            up_to: None,
            encoding: NorthboundNotificationEncoding::Xml,
            capability_queue: 1,
            protocole,
        }
    }

    #[test]
    fn buffer_refuses_null_capacity() {
        assert!(matches!(
            NorthboundReplayBuffer::new(0, 32),
            Err(NorthFlowError::AbsentCapability)
        ));
    }

    #[test]
    fn window_rfc8639_excludes_exactly_both_bounds() {
        let mut buffer = NorthboundReplayBuffer::new(4, 16).expect("la capacité du test est valide");
        for id in 1..=3 {
            buffer
                .add(event(id, id as i64))
                .expect("l'événement tient dans le tampon");
        }
        let outcome = buffer
            .replay(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(1)),
                Some(NorthboundDateTime(3)),
            )
            .expect("la fenêtre temporelle est valide");
        assert_eq!(outcome.events.len(), 1);
        assert_eq!(outcome.events[0].time, NorthboundDateTime(2));
        assert_eq!(outcome.replay_start_time_revision, None);
    }

    #[test]
    fn replay_rfc8639_revises_purged_start_and_responds_with_watermark() {
        let mut buffer = NorthboundReplayBuffer::new(2, 16).expect("la capacité du test est valide");
        buffer.add(event(1, 1)).expect("l'événement tient");
        buffer.add(event(2, 2)).expect("l'événement tient");
        buffer.add(event(3, 3)).expect("l'événement tient");
        let outcome = buffer
            .replay(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(0)),
                None,
            )
            .expect("un départ purgé est révisé si l'historique reste disponible");
        assert_eq!(outcome.replay_start_time_revision, Some(NorthboundDateTime(1)));
        assert_eq!(outcome.events.len(), 2);
        assert_eq!(outcome.events[0].time, NorthboundDateTime(2));
        assert_eq!(outcome.events[1].time, NorthboundDateTime(3));
    }

    #[test]
    fn replay_rfc8639_without_watermark_is_explicitly_refused() {
        let mut buffer = NorthboundReplayBuffer::new(2, 16).expect("la capacité du test est valide");
        buffer.add(event(1, 1)).expect("l'événement tient");
        assert!(matches!(
            buffer.replay(
                NorthSubscriptionProtocol::Netconf8639,
                Some(NorthboundDateTime(0)),
                None,
            ),
            Err(NorthFlowError::ReplayUnavailable)
        ));
    }

    #[test]
    fn budget_subscriber_is_refused_before_bytes_bound_excess() {
        assert!(matches!(
            verify_subscriber_queue_budget(SUBSCRIBER_QUEUE_SIZE_MAX, 0, 1),
            Err(NorthFlowError::FullBuffer)
        ));
        assert!(matches!(
            verify_subscriber_queue_budget(0, SUBSCRIBER_QUEUES_SIZE_MAX, 1),
            Err(NorthFlowError::FullBuffer)
        ));
        assert_eq!(verify_subscriber_queue_budget(10, 20, 30), Ok((40, 50)));
    }

    #[test]
    fn measure_replay_at_maximum_capacity() {
        let mut buffer = NorthboundReplayBuffer::new(REPLAY_EVENTS_MAX, REPLAY_BUFFER_SIZE_MAX)
            .expect("les plafonds du contrat sont valides");
        for id in 1..=REPLAY_EVENTS_MAX as u64 {
            let mut event = event(id, id as i64);
            event.notification.content = (0..6_710)
                .map(|index_value| ((index_value + id as usize) % 251) as u8)
                .collect();
            buffer
                .add(event)
                .expect("chaque événement tient dans le tampon maximal");
        }
        let start = std::time::Instant::now();
        let outcome = buffer
            .replay(
                NorthSubscriptionProtocol::RestconfSse,
                Some(NorthboundDateTime(1)),
                None,
            )
            .expect("le rejeu RESTCONF inclusif est disponible");
        let duration = start.elapsed();
        assert_eq!(outcome.events.len(), REPLAY_EVENTS_MAX);
        println!("rejeu-{}-events: {:?}", REPLAY_EVENTS_MAX, duration);
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn buffer_saturation_evicts_oldest_events() {
        let mut buffer = NorthboundReplayBuffer::new(2, 16).expect("la capacité est valide");
        assert!(buffer.add(event(1, 10)).is_ok());
        assert!(buffer.add(event(2, 20)).is_ok());
        assert!(buffer.add(event(3, 30)).is_ok());
        let ids = buffer
            .since(NorthboundDateTime(20))
            .map(|list| list.into_iter().map(|e| e.id).collect::<Vec<_>>());
        assert_eq!(ids, Ok(vec![2, 3]));
    }

    // exigence: RFC8341-3.4.5-MUST-3
    #[test]
    fn publication_delivers_event_to_subscriber_queue() {
        let engine = engine_nacm_default().expect("la configuration par défaut est valide");
        let mut manager =
            NorthSubscriptionManager::with_nacm_engine(Arc::new(RwLock::new(engine)));
        let session = super::NorthboundSession {
            identifier: "session-locale-test".to_owned(),
            nacm: crate::nacm::SessionNacm::authenticated("operateur-test".to_owned(), Vec::new()),
            transport_secured: true,
        };
        let request = super::NorthboundSubscribeRequest {
            flow: NorthEventsFlow::Netconf,
            filter: super::NorthNotificationFilter::NoneValue,
            since: None,
            up_to: None,
            encoding: NorthboundNotificationEncoding::Xml,
            capability_queue: 1,
            protocole: NorthSubscriptionProtocol::Netconf8639,
        };
        let subscription = manager.subscribe(session, request);
        assert!(subscription.is_ok());
        if let Ok((_, receiver)) = subscription {
            let outcome = manager.publish(event(1, 10));
            assert!(outcome.is_ok_and(|summary| summary.queued_updates == 1));
            assert!(matches!(
                receiver.try_recv(),
                Ok(super::NorthDeliveryEvent::Notification(_))
            ));
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn requests_and_sessions_do_not_expose_credentials_in_debug() {
        let session = session_test();
        let request = request_test(NorthSubscriptionProtocol::Netconf8639);
        let subscription = super::NorthboundSubscription {
            identifier: super::SubscriptionIdentifier(4),
            session: session.identifier.clone(),
            filter: request.clone(),
        };
        assert!(!format!("{session:?}{request:?}{subscription:?}").contains("session-test"));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn buffer_refuses_too_large_events_and_repeated_identifiers() {
        let mut buffer = NorthboundReplayBuffer::new(2, 16).expect("la capacité est valide");
        let mut too_big = event(1, 1);
        too_big.notification.content = vec![b'x'; 17];
        assert_eq!(buffer.add(too_big), Err(NorthFlowError::FullBuffer));
        assert!(buffer.add(event(2, 2)).is_ok());
        assert_eq!(
            buffer.add(event(2, 3)),
            Err(NorthFlowError::Encoding)
        );
        assert_eq!(
            buffer.since(NorthboundDateTime(1)),
            Err(NorthFlowError::ReplayUnavailable)
        );
    }

    // exigence: RFC5277-3.4-MUST-1
    #[test]
    fn replay_refuses_invalid_window_and_purged_start_outside_rfc8639() {
        let mut buffer = NorthboundReplayBuffer::new(1, 16).expect("la capacité est valide");
        assert!(buffer.add(event(1, 10)).is_ok());
        assert!(buffer.add(event(2, 20)).is_ok());
        assert_eq!(
            buffer.replay(
                NorthSubscriptionProtocol::RestconfSse,
                Some(NorthboundDateTime(30)),
                Some(NorthboundDateTime(20)),
            ),
            Err(NorthFlowError::InvalidRequest)
        );
        assert_eq!(
            buffer.replay(
                NorthSubscriptionProtocol::Netconf5277,
                Some(NorthboundDateTime(10)),
                None,
            ),
            Err(NorthFlowError::ReplayUnavailable)
        );
    }

    // exigence: RFC8639-2.4.4-MUST-1
    #[test]
    fn cycle_life_verified_owner_and_emits_markers() {
        let mut manager = NorthSubscriptionManager::default();
        let (subscription, receiver) = manager
            .subscribe(
                session_test(),
                request_test(NorthSubscriptionProtocol::Netconf8639),
            )
            .expect("la demande est valide");
        assert_eq!(
            manager.delete(subscription.identifier, session_test()),
            Ok(())
        );
        assert_eq!(
            receiver.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        );

        let (other, rx) = manager
            .subscribe(
                session_test(),
                request_test(NorthSubscriptionProtocol::Netconf8639),
            )
            .expect("un nouvel abonnement est permis");
        let bad_owner = super::NorthboundSession {
            identifier: "autre-session".to_owned(),
            ..session_test()
        };
        assert_eq!(
            manager.delete(other.identifier, bad_owner.clone()),
            Err(NorthFlowError::AccessDenied)
        );
        let mut new_request = request_test(NorthSubscriptionProtocol::Netconf8639);
        new_request.filter = super::NorthNotificationFilter::XPath("/x".to_owned());
        assert!(
            manager
                .modify(other.identifier, &session_test(), new_request)
                .is_ok()
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(super::NorthDeliveryEvent::ChangeState(
                super::NorthSubscriptionState::Altered
            ))
        ));
        assert_eq!(manager.kill(other.identifier), Ok(()));
        assert!(matches!(
            rx.try_recv(),
            Ok(super::NorthDeliveryEvent::ChangeState(
                super::NorthSubscriptionState::Terminated
            ))
        ));
    }

    // exigence: RFC8639-2.6-MUST-1
    #[test]
    fn publication_applies_flow_filter_and_respects_bounded_queues() {
        let mut manager = NorthSubscriptionManager::default();
        let mut request = request_test(NorthSubscriptionProtocol::Netconf8639);
        request.filter = super::NorthNotificationFilter::XPath("/x".to_owned());
        let (_, receiver) = manager
            .subscribe(session_test(), request)
            .expect("la demande est valide");
        let first = manager.publish(event(1, 1));
        assert!(first.is_ok_and(|b| b.queued_updates == 1));
        let second = manager.publish(event(2, 2));
        assert!(second.is_ok_and(|b| b.terminated_items == 1));
        assert!(matches!(
            receiver.try_recv(),
            Ok(super::NorthDeliveryEvent::Notification(_))
        ));
        let mut bad_flow = event(3, 3);
        bad_flow.notification.flow = "audit".to_owned();
        assert_eq!(
            manager.publish(bad_flow),
            Err(NorthFlowError::UnknownFlow)
        );
    }

    // exigence: RFC8341-3.4.5-MUST-3
    #[test]
    fn removal_nacm_permission_terminates_subscription_before_next_notification() {
        let engine_initial = engine_nacm_default().expect("le moteur de départ est valide");
        let engine_shared = Arc::new(RwLock::new(engine_initial));
        let mut manager =
            NorthSubscriptionManager::with_nacm_engine(Arc::clone(&engine_shared));
        let (_, receiver) = manager
            .subscribe(
                session_test(),
                request_test(NorthSubscriptionProtocol::Netconf8639),
            )
            .expect("la souscription est valide");
        assert!(manager.publish(event(1, 1)).is_ok());
        assert!(matches!(
            receiver.try_recv(),
            Ok(super::NorthDeliveryEvent::Notification(_))
        ));

        let engine_denial = crate::nacm::NacmEngine::do_load(
            crate::nacm::RulesInForce {
                generation: 2,
                active: true,
                operational_configuration: true,
                active_external_groups: false,
                exec_default: crate::nacm::DecisionNacm::Refused,
                reading_default: crate::nacm::DecisionNacm::Refused,
                default_write: crate::nacm::DecisionNacm::Refused,
                lists: Vec::new(),
            },
            None,
        )
        .expect("le moteur mis à jour est valide");
        if let Ok(mut engine) = engine_shared.write() {
            *engine = engine_denial;
        }
        let outcome = manager.publish(event(2, 2));
        assert!(outcome.is_ok_and(|summary| summary.terminated_items == 1));
        assert_eq!(
            receiver.try_recv(),
            Ok(super::NorthDeliveryEvent::ChangeState(
                super::NorthSubscriptionState::Terminated
            ))
        );
        assert_eq!(
            receiver.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        );
    }
}
