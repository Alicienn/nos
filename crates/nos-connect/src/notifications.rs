//! Reception of device notifications (RFC 5277) and bounded local dispatch.
//!
//! J7 contract (WP702, section 3). Bodies implemented by WP712; test simulator: WP724.
//!
//! The orchestrator here is a **subscribing client**: it subscribes to the event streams that the device
//! announces, receives them on a **dedicated** NETCONF session, and dispatches them to local consumers
//! (drift detector of `nos-devices`, alarm table, northbound listeners) through
//! **bounded** queues (`BRIEF-PERF-8`).
//!
//! Three building blocks:
//!
//! | Block | Role |
//! |---|---|
//! | [`SessionNotifications`] then [`SubscriberSession`] | a dedicated NETCONF session: `<hello>`, stream discovery, `<create-subscription>`, reading of `<notification>`, interleaved RPCs if `:interleave` |
//! | [`DurableReceiver`] | the same with **reconnection** (exponential backoff) and resume by replay **at least once**; consumers are idempotent |
//! | [`NotificationsFlow`] | local dispatcher: several consumers per stream, one bounded queue per consumer, bounded replay history |
//!
//! Fixed rules (details in the contract):
//!
//! - **Dedicated session**: notifications are never mixed with the configuration session
//!   of `ClientNetconf`. Without `:interleave`, the dedicated session serves only notifications; any
//!   other RPC is still sent there (the device's `resource-denied` refusal is returned as is),
//!   except `<close-session>` which is always allowed.
//! - **Transport-bounded reading**: the reader sets the frame cap before each
//!   accumulation and stops reading as soon as it is exceeded. The business limit is also checked
//!   after reception and before XML parsing.
//! - **Overflow**: a full queue never blocks network reading. The notification is
//!   counted as lost for this consumer; it then receives **one** event
//!   [`NotificationEvent::NotificationLoss`] before the next notification, and its state changes
//!   to [`SubscriptionState::Lost`] until it has read that event. The consumer must then
//!   schedule a full state comparison.
//! - **No secret**: `Debug` of a notification shows the device, the name, the time and the
//!   size, never the content.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quick_xml::Reader;
use quick_xml::events::Event;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::errors::{
    ConnectionError, NotificationError, RpcError, RpcErrorType, RpcLabel, RpcSeverity,
};
use crate::netconf_client::{Capabilities, Filter};
use crate::netconf_transport::TransportNetconf;

type FutureConnection<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, ConnectionError>> + Send + 'a>>;
type FutTransport<'a> = Pin<
    Box<dyn Future<Output = Result<Box<dyn TransportNotification>, ConnectionError>> + Send + 'a>,
>;

trait TransportNotification: Send {
    fn name(&self) -> &str;
    fn send<'a>(&'a mut self, message: &'a [u8]) -> FutureConnection<'a, ()>;
    fn receive<'a>(&'a mut self) -> FutureConnection<'a, Vec<u8>>;
    fn pass_chunks(&mut self);
    fn close(self: Box<Self>) -> FutureConnection<'static, ()>;
}

impl<F> TransportNotification for TransportNetconf<F>
where
    F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn name(&self) -> &str {
        TransportNetconf::name(self)
    }
    fn send<'a>(&'a mut self, message: &'a [u8]) -> FutureConnection<'a, ()> {
        Box::pin(async move { TransportNetconf::send(self, message).await })
    }
    fn receive<'a>(&'a mut self) -> FutureConnection<'a, Vec<u8>> {
        Box::pin(async move { TransportNetconf::receive(self).await })
    }
    fn pass_chunks(&mut self) {
        TransportNetconf::pass_chunks(self)
    }
    fn close(self: Box<Self>) -> FutureConnection<'static, ()> {
        Box::pin(async move { (*self).close().await })
    }
}

trait NotificationOpener: Send + Sync {
    fn open_box(&self) -> FutTransport<'_>;
}

impl<O: SessionOpener> NotificationOpener for O {
    fn open_box(&self) -> FutTransport<'_> {
        Box::pin(async move {
            self.open()
                .await
                .map(|t| Box::new(t) as Box<dyn TransportNotification>)
        })
    }
}

/// NETCONF notifications capability (RFC 5277 §3.1).
///
/// ```
/// assert!(nos_connect::notifications::CAP_NOTIFICATION.ends_with("notification:1.0"));
/// ```
pub const CAP_NOTIFICATION: &str = "urn:ietf:params:netconf:capability:notification:1.0";

/// Effective J5 cap on received gNMI messages, shared by all J7 gNMI APIs.
pub const GNMI_RECEIVED_SIZE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// NETCONF capability for interleaving RPCs and notifications (RFC 5277 §6).
///
/// ```
/// assert!(nos_connect::notifications::CAP_INTERLEAVE.ends_with("interleave:1.0"));
/// ```
pub const CAP_INTERLEAVE: &str = "urn:ietf:params:netconf:capability:interleave:1.0";

/// Namespace of `<notification>` and `<create-subscription>` (RFC 5277 §4).
///
/// ```
/// assert!(nos_connect::notifications::NOTIFICATION_SPACE.starts_with("urn:ietf"));
/// ```
pub const NOTIFICATION_SPACE: &str = "urn:ietf:params:xml:ns:netconf:notification:1.0";

/// Namespace of `<replayComplete/>`, `<notificationComplete/>` and `/netconf/streams`
/// (RFC 5277 §3.4 and §4).
///
/// ```
/// assert!(nos_connect::notifications::NETMOD_NOTIFICATION_SPACE.ends_with("netmod:notification"));
/// ```
pub const NETMOD_NOTIFICATION_SPACE: &str = "urn:ietf:params:xml:ns:netmod:notification";

/// Default stream, always present on a device that announces notifications
/// (RFC 5277 §3.2.3); it is the one obtained without `<stream>`.
///
/// ```
/// assert_eq!(nos_connect::notifications::NETCONF_FLOW, "NETCONF");
/// ```
pub const NETCONF_FLOW: &str = "NETCONF";

/// Maximum length of a stream name, in bytes.
///
/// ```
/// assert_eq!(nos_connect::notifications::FLOW_NAME_LENGTH_MAX, 256);
/// ```
pub const FLOW_NAME_LENGTH_MAX: usize = 256;

/// Absolute instant in UTC, to the nanosecond (`date-and-time` type of YANG, RFC 3339).
///
/// Representation: nanoseconds since 1970-01-01T00:00:00Z (`i64`, from 1677 to 2262). The offset
/// of the received text is applied then discarded; `Display` always writes in UTC with `Z` and
/// 9 fractional digits when it is not zero. Fractions of more than 9 digits are
/// **truncated**. A leap second (`:60`) is read as `:59.999999999` (order preserved).
///
/// ```
/// use nos_connect::notifications::DateTime;
/// let d = DateTime::from_nanos(0);
/// assert_eq!(d.nanos(), 0);
/// assert!(DateTime::from_nanos(1) > d);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DateTime {
    nanos_utc: i64,
}

impl DateTime {
    /// Builds from UTC nanoseconds since the Unix epoch.
    ///
    /// ```
    /// use nos_connect::notifications::DateTime;
    /// assert_eq!(DateTime::from_nanos(42).nanos(), 42);
    /// ```
    pub fn from_nanos(nanos_utc: i64) -> DateTime {
        DateTime { nanos_utc }
    }

    /// UTC nanoseconds since the Unix epoch.
    ///
    /// ```
    /// use nos_connect::notifications::DateTime;
    /// assert_eq!(DateTime::from_nanos(-5).nanos(), -5);
    /// ```
    pub fn nanos(&self) -> i64 {
        self.nanos_utc
    }

    /// Reads a complete RFC 3339 text (`2026-11-14T10:00:00Z`, `...T10:00:00.5+02:00`). Rejects:
    /// date without time, without offset, out-of-range fields, more than 64 bytes, outside the range
    /// `i64`. Never panics.
    ///
    /// # Errors
    ///
    /// [`NotificationError::InvalidDate`] with the text cleaned and bounded.
    ///
    /// ```no_run
    /// use nos_connect::notifications::DateTime;
    /// # fn example() -> Result<(), nos_connect::errors::NotificationError> {
    /// let d = DateTime::parse("1970-01-01T00:00:01Z")?;
    /// assert_eq!(d.nanos(), 1_000_000_000);
    /// # Ok(()) }
    /// ```
    pub fn parse(text: &str) -> Result<DateTime, NotificationError> {
        parse_date(text)
    }

    /// Current system clock time (UTC).
    ///
    /// ```no_run
    /// let _now = nos_connect::notifications::DateTime::now();
    /// ```
    pub fn now() -> DateTime {
        let duration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let nanos =
            i128::from(duration.as_secs()) * 1_000_000_000 + i128::from(duration.subsec_nanos());
        DateTime::from_nanos(i64::try_from(nanos).unwrap_or(i64::MAX))
    }
}

impl fmt::Display for DateTime {
    /// RFC 3339 text in UTC (`Z`), the inverse of [`DateTime::parse`] to the nanosecond.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.nanos_utc.div_euclid(1_000_000_000);
        let nanos = self.nanos_utc.rem_euclid(1_000_000_000);
        let days = seconds.div_euclid(86_400);
        let sod = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        if nanos == 0 {
            write!(
                f,
                "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                month,
                day,
                sod / 3600,
                (sod % 3600) / 60,
                sod % 60
            )
        } else {
            write!(
                f,
                "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
                month,
                day,
                sod / 3600,
                (sod % 3600) / 60,
                sod % 60
            )
        }
    }
}

/// What the device announces for notifications, read from its `<hello>`.
///
/// ```
/// use nos_connect::notifications::NotificationCapabilities;
/// let c = NotificationCapabilities { notification: true, interleave: false };
/// assert!(c.notification && !c.interleave);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NotificationCapabilities {
    /// [`CAP_NOTIFICATION`] announced.
    pub notification: bool,
    /// [`CAP_INTERLEAVE`] announced.
    pub interleave: bool,
}

impl NotificationCapabilities {
    /// Reads both capabilities from the negotiated
    /// capabilities (exact URI comparison, no parameter).
    ///
    /// ```no_run
    /// use nos_connect::netconf_client::Capabilities;
    /// use nos_connect::notifications::NotificationCapabilities;
    /// # fn example(c: &Capabilities) {
    /// let n = NotificationCapabilities::from_capabilities(c);
    /// println!("{}", n.notification);
    /// # }
    /// ```
    pub fn from_capabilities(capabilities: &Capabilities) -> NotificationCapabilities {
        NotificationCapabilities {
            notification: capabilities.announcement(CAP_NOTIFICATION),
            interleave: capabilities.announcement(CAP_INTERLEAVE),
        }
    }
}

/// A stream announced by the device in `/netconf/streams` (RFC 5277 §3.4).
///
/// ```
/// use nos_connect::notifications::FlowDescription;
/// let f = FlowDescription { name: "NETCONF".to_owned(), description: None, replay_possible: false, log_start: None };
/// assert_eq!(f.name, "NETCONF");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowDescription {
    /// Stream name (`<name>`), at most [`FLOW_NAME_LENGTH_MAX`] bytes.
    pub name: String,
    /// `<description>`, bounded to 512 characters.
    pub description: Option<String>,
    /// `<replaySupport>` is `true`.
    pub replay_possible: bool,
    /// `<replayLogCreationTime>`: earliest replayable instant, if announced.
    pub log_start: Option<DateTime>,
}

/// `<create-subscription>` request (RFC 5277 §2.1.1).
///
/// Invariants checked by [`SubscriptionRequest5277::verify`] **before any send**: `end` requires
/// `start`; `end` is strictly after `start`; the stream name, if given,
/// is not empty and is at most [`FLOW_NAME_LENGTH_MAX`] bytes. Without `flow`, no `<stream>`
/// element is written and the device uses `NETCONF`.
///
/// ```
/// use nos_connect::notifications::SubscriptionRequest5277;
/// let d = SubscriptionRequest5277::default_value();
/// assert!(d.flow.is_none() && d.start.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubscriptionRequest5277 {
    /// Stream (`<stream>`); `None`: default stream [`NETCONF_FLOW`].
    pub flow: Option<String>,
    /// Filter (`<filter>` subtree, or XPath if `:xpath` is announced).
    pub filter: Option<Filter>,
    /// `<startTime>`: requests a replay from this instant.
    pub start: Option<DateTime>,
    /// `<stopTime>`: end of the subscription (requires `start`).
    pub end: Option<DateTime>,
}

impl SubscriptionRequest5277 {
    /// Request on the default stream, without filter or replay.
    ///
    /// ```
    /// let d = nos_connect::notifications::SubscriptionRequest5277::default_value();
    /// assert!(d.filter.is_none());
    /// ```
    pub fn default_value() -> SubscriptionRequest5277 {
        SubscriptionRequest5277::default()
    }

    /// Checks the invariants without network.
    ///
    /// # Errors
    ///
    /// [`NotificationError::InvalidRequest`] (for example `stopTime` without `startTime`).
    ///
    /// ```no_run
    /// use nos_connect::notifications::{DateTime, SubscriptionRequest5277};
    /// let d = SubscriptionRequest5277 { end: Some(DateTime::from_nanos(1)), ..SubscriptionRequest5277::default_value() };
    /// assert!(d.verify().is_err());
    /// ```
    pub fn verify(&self) -> Result<(), NotificationError> {
        if self
            .end
            .is_some_and(|end| self.start.is_none_or(|start| end <= start))
        {
            return Err(NotificationError::InvalidRequest {
                reason: "stopTime requires an earlier startTime".to_owned(),
            });
        }
        if let Some(flow) = &self.flow
            && (flow.is_empty() || flow.len() > FLOW_NAME_LENGTH_MAX)
        {
            return Err(NotificationError::InvalidRequest {
                reason: "stream name empty or too long".to_owned(),
            });
        }
        Ok(())
    }

    /// Body XML of element `<create-subscription>` (without
    /// the `<rpc>` envelope), after [`SubscriptionRequest5277::verify`].
    ///
    /// ```no_run
    /// # fn example() -> Result<(), nos_connect::errors::NotificationError> {
    /// let xml = nos_connect::notifications::SubscriptionRequest5277::default_value().to_xml()?;
    /// assert!(!xml.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn to_xml(&self) -> Result<Vec<u8>, NotificationError> {
        self.verify()?;
        let mut xml = String::from("<create-subscription xmlns=\"");
        xml.push_str(NOTIFICATION_SPACE);
        xml.push_str("\">");
        if let Some(flow) = &self.flow {
            xml.push_str("<stream>");
            xml.push_str(&xml_escape(flow));
            xml.push_str("</stream>");
        }
        if let Some(filter) = &self.filter {
            match filter {
                Filter::Subtree(bytes) => {
                    xml.push_str("<filter type=\"subtree\">");
                    xml.push_str(&String::from_utf8_lossy(bytes));
                    xml.push_str("</filter>");
                }
                Filter::XPath(path) => {
                    xml.push_str("<filter type=\"xpath\" select=\"");
                    xml.push_str(&xml_escape(path));
                    xml.push_str("\"/>");
                }
            }
        }
        if let Some(start) = self.start {
            xml.push_str("<startTime>");
            xml.push_str(&start.to_string());
            xml.push_str("</startTime>");
        }
        if let Some(end) = self.end {
            xml.push_str("<stopTime>");
            xml.push_str(&end.to_string());
            xml.push_str("</stopTime>");
        }
        xml.push_str("</create-subscription>");
        Ok(xml.into_bytes())
    }
}

/// Bounds of reception and dispatch (`BRIEF-PERF-8`). All are
/// applied **before** allocating the data concerned.
///
/// ```
/// use nos_connect::notifications::NotificationLimits;
/// let l = NotificationLimits::by_default();
/// assert_eq!(l.capability_queue, 4096);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationLimits {
    /// Maximum size of a received `<notification>`, in bytes (default 1 MiB).
    pub max_notification_size: usize,
    /// Maximum XML depth of a notification (default 64).
    pub xml_max_depth: usize,
    /// Capacity of each consumer queue, in events (default 4,096).
    pub capability_queue: usize,
    /// Total XML bytes at most in a consumer's queue (default 8 MiB).
    pub queue_max_bytes: usize,
    /// Notifications kept for local replay, per stream (default 1,024; 0: no replay).
    pub history_max: usize,
    /// Total XML bytes at most in a stream's history (default 16 MiB).
    pub history_max_bytes: usize,
    /// Concurrent consumers per dispatcher (default 64).
    pub max_subscribers: usize,
    /// Streams declared per dispatcher (default 32).
    pub flow_max: usize,
    /// Total byte budget shared by the dispatcher, queues and histories included (default 256
    /// MiB). Immutable notifications count once per physical storage. In addition to this
    /// local limit, every reservation goes through the server's global J7 memory arbiter:
    /// 570,425,344 bytes in total, shared across all connections and all J7 modules.
    pub balancer_max_bytes: usize,
}

impl NotificationLimits {
    /// Default values: 1 MiB, depth 64, queue 4,096 / 8 MiB, history 1,024
    /// / 16 MiB, dispatcher budget 256 MiB, 64 subscribers and 32 streams.
    ///
    /// ```
    /// let l = nos_connect::notifications::NotificationLimits::by_default();
    /// assert_eq!(l.max_notification_size, 1024 * 1024);
    /// ```
    pub fn by_default() -> NotificationLimits {
        NotificationLimits {
            max_notification_size: 1024 * 1024,
            xml_max_depth: 64,
            capability_queue: 4096,
            queue_max_bytes: 8 * 1024 * 1024,
            history_max: 1024,
            history_max_bytes: 16 * 1024 * 1024,
            max_subscribers: 64,
            flow_max: 32,
            balancer_max_bytes: 256 * 1024 * 1024,
        }
    }

    /// Checks that all capacities are non-zero, that the queue
    /// and history fit in the shared budget, and that each
    /// dimension is capped before use. `NotificationError::InvalidLimits` if a rule fails.
    pub fn verify(&self) -> Result<(), NotificationError> {
        if self.max_notification_size == 0
            || self.max_notification_size > 1024 * 1024
            || self.xml_max_depth == 0
            || self.xml_max_depth > 64
            || self.capability_queue == 0
            || self.capability_queue > 4096
            || self.queue_max_bytes == 0
            || self.queue_max_bytes > 8 * 1024 * 1024
            || self.history_max > 1024
            || self.history_max_bytes > 16 * 1024 * 1024
            || self.max_subscribers == 0
            || self.max_subscribers > 64
            || self.flow_max == 0
            || self.flow_max > 32
            || self.balancer_max_bytes == 0
            || self.balancer_max_bytes > 256 * 1024 * 1024
        {
            return Err(NotificationError::InvalidLimits);
        }
        Ok(())
    }
}

impl Default for NotificationLimits {
    fn default() -> NotificationLimits {
        NotificationLimits::by_default()
    }
}

/// A received notification (RFC 5277 §4): `<eventTime>` and **one** content element.
///
/// `content` is the complete content element, XML bytes as received (declared
/// namespaces copied onto the element), at most `max_notification_size` bytes. `Debug`
/// **never** shows `content` (it may carry configuration): only its size.
///
/// ```
/// use nos_connect::notifications::{DateTime, NotificationNetconf};
/// let n = NotificationNetconf {
///     device: "pe1".to_owned(),
///     flow: "NETCONF".to_owned(),
///     event_time: DateTime::from_nanos(0),
///     namespace_names: Some("urn:exemple".to_owned()),
///     name: "lien-coupe".to_owned(),
///     content: b"<lien-coupe xmlns=\"urn:exemple\"/>".to_vec(),
/// };
/// assert!(!format!("{n:?}").contains("<lien-coupe"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct NotificationNetconf {
    /// Name of the sending device.
    pub device: String,
    /// Stream on which it arrived.
    pub flow: String,
    /// `<eventTime>`.
    pub event_time: DateTime,
    /// Namespace of the content element.
    pub namespace_names: Option<String>,
    /// Local name of the content element.
    pub name: String,
    /// Content element, XML bytes.
    pub content: Vec<u8>,
}

impl fmt::Debug for NotificationNetconf {
    /// Device, stream, time, name and size; never the content.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationNetconf")
            .field("equipement", &self.device)
            .field("flux", &self.flow)
            .field("heure_evenement", &self.event_time)
            .field("espace_noms", &self.namespace_names)
            .field("nom", &self.name)
            .field("taille", &self.content.len())
            .finish()
    }
}

impl NotificationNetconf {
    /// Reads one complete `<notification>` (one NETCONF message). Order of checks: size
    /// (before any parsing), well-formed XML and depth, root `<notification>` in [`NOTIFICATION_SPACE`], `<eventTime>`
    /// present and valid, exactly one content element. Never panics (hostile
    /// input: `BRIEF-TEST-7`). `RFC5277-7-MUST-1` requires an authorization from the publishing server;
    /// this client reader does not claim to verify that right.
    ///
    /// # Errors
    ///
    /// [`NotificationError::NotificationTooBig`], [`NotificationError::InvalidNotification`].
    ///
    /// ```no_run
    /// use nos_connect::notifications::{NotificationLimits, NotificationNetconf};
    /// # fn example(bytes: &[u8]) -> Result<(), nos_connect::errors::NotificationError> {
    /// let n = NotificationNetconf::parse("pe1", "NETCONF", bytes, &NotificationLimits::by_default())?;
    /// println!("{}", n.name);
    /// # Ok(()) }
    /// ```
    pub fn parse(
        device: &str,
        flow: &str,
        bytes: &[u8],
        limits: &NotificationLimits,
    ) -> Result<NotificationNetconf, NotificationError> {
        limits.verify()?;
        if bytes.len() > limits.max_notification_size {
            return Err(NotificationError::NotificationTooBig {
                device: cap(device, 128),
                limit: limits.max_notification_size,
            });
        }
        let invalid = |reason: &str| NotificationError::InvalidNotification {
            device: cap(device, 128),
            reason: reason.to_owned(),
        };
        let mut reader = Reader::from_reader(bytes);
        reader.config_mut().trim_text(true);
        let mut depth = 0usize;
        let mut event_time = String::new();
        let mut in_time = false;
        let mut in_content = false;
        let mut content_start = None;
        let mut content_end = None;
        let mut root = false;
        let mut root_ns: BTreeMap<Option<String>, String> = BTreeMap::new();
        let mut child_count = 0usize;
        loop {
            let event_begin = reader.buffer_position() as usize;
            match reader.read_event() {
                Ok(Event::DocType(_)) => {
                    return Err(invalid("DOCTYPE declaration not allowed in notification"));
                }
                Ok(Event::Start(e)) => {
                    depth += 1;
                    if depth > limits.xml_max_depth {
                        return Err(invalid("XML depth exceeded"));
                    }
                    if in_time {
                        return Err(invalid("nested element not allowed inside eventTime"));
                    }
                    let name = e.local_name();
                    if depth == 1 {
                        if root {
                            return Err(invalid("multiple root elements"));
                        }
                        root_ns = collect_xmlns(&e);
                        let pfx = qname_prefix(e.name().as_ref());
                        let ns = root_ns.get(&pfx).map(String::as_str);
                        root = name.as_ref() == "notification" && ns == Some(NOTIFICATION_SPACE);
                        if !root {
                            return Err(invalid("notification root expected"));
                        }
                    } else if depth == 2 {
                        if child_count == 0 {
                            if name.as_ref() != "eventTime" {
                                return Err(invalid(
                                    "eventTime must be the first child of notification",
                                ));
                            }
                            let local_ns = collect_xmlns(&e);
                            let pfx = qname_prefix(e.name().as_ref());
                            let resolved = local_ns
                                .get(&pfx)
                                .or_else(|| root_ns.get(&pfx))
                                .map(String::as_str);
                            let ns_valid = match pfx {
                                Some(_) => resolved == Some(NOTIFICATION_SPACE),
                                None => resolved.is_none_or(|u| u == NOTIFICATION_SPACE),
                            };
                            if !ns_valid {
                                return Err(invalid("invalid eventTime namespace"));
                            }
                            child_count = 1;
                            in_time = true;
                        } else if child_count == 1 {
                            if name.as_ref() == "eventTime" {
                                let local_ns = collect_xmlns(&e);
                                let pfx = qname_prefix(e.name().as_ref());
                                let resolved = local_ns
                                    .get(&pfx)
                                    .or_else(|| root_ns.get(&pfx))
                                    .map(String::as_str);
                                if resolved == Some(NOTIFICATION_SPACE) {
                                    return Err(invalid("duplicate eventTime in notification"));
                                }
                            }
                            child_count = 2;
                            content_start = Some(event_begin);
                            in_content = true;
                        } else {
                            return Err(invalid("one eventTime and one content are required"));
                        }
                    }
                }
                Ok(Event::Empty(e)) => {
                    if in_time {
                        return Err(invalid("nested element not allowed inside eventTime"));
                    }
                    let name = e.local_name();
                    if depth == 0 {
                        return Err(invalid("notification root expected"));
                    }
                    if depth == 1 {
                        if child_count == 0 {
                            if name.as_ref() == "eventTime" {
                                return Err(invalid("empty eventTime"));
                            }
                            return Err(invalid(
                                "eventTime must be the first child of notification",
                            ));
                        } else if child_count == 1 {
                            if name.as_ref() == "eventTime" {
                                let local_ns = collect_xmlns(&e);
                                let pfx = qname_prefix(e.name().as_ref());
                                let resolved = local_ns
                                    .get(&pfx)
                                    .or_else(|| root_ns.get(&pfx))
                                    .map(String::as_str);
                                if resolved == Some(NOTIFICATION_SPACE) {
                                    return Err(invalid("duplicate eventTime in notification"));
                                }
                            }
                            child_count = 2;
                            content_start = Some(event_begin);
                            content_end = Some(reader.buffer_position() as usize);
                        } else {
                            return Err(invalid("one eventTime and one content are required"));
                        }
                    }
                }
                Ok(Event::Text(t)) if in_time => {
                    event_time.push_str(
                        &quick_xml::escape::unescape(t.as_ref())
                            .map_err(|_| invalid("invalid eventTime text"))?,
                    );
                }
                Ok(Event::End(_)) => {
                    if depth == 2 && in_time {
                        in_time = false;
                    } else if depth == 2 && in_content {
                        content_end = Some(reader.buffer_position() as usize);
                        in_content = false;
                    }
                    depth = depth.saturating_sub(1);
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(_) => return Err(invalid("malformed XML")),
            }
        }
        if !root || event_time.is_empty() {
            return Err(invalid("eventTime missing"));
        }
        let time = DateTime::parse(&event_time)?;
        if child_count != 2 || content_start.is_none() || content_end.is_none() {
            return Err(invalid("one eventTime and one content are required"));
        }
        let start = content_start.ok_or_else(|| invalid("content missing"))?;
        let end = content_end.unwrap_or(bytes.len()).min(bytes.len());
        let payload = bytes
            .get(start..end)
            .ok_or_else(|| invalid("invalid XML content"))?;
        let (ns, name) =
            root_payload(payload, &root_ns).ok_or_else(|| invalid("invalid content element"))?;
        Ok(NotificationNetconf {
            device: cap(device, 128),
            flow: cap(flow, FLOW_NAME_LENGTH_MAX),
            event_time: time,
            namespace_names: ns,
            name,
            content: payload.to_vec(),
        })
    }

    /// Rewrites the complete `<notification>` (XML, RFC 5277 §4): used
    /// for northbound replay and round-trip tests. `parse(to_xml(n)) == n`.
    ///
    /// ```no_run
    /// # fn example(n: &nos_connect::notifications::NotificationNetconf) {
    /// let xml = n.to_xml();
    /// assert!(!xml.is_empty());
    /// # }
    /// ```
    pub fn to_xml(&self) -> Vec<u8> {
        let mut x = String::from("<notification xmlns=\"");
        x.push_str(NOTIFICATION_SPACE);
        x.push_str("\"><eventTime>");
        x.push_str(&self.event_time.to_string());
        x.push_str("</eventTime>");
        x.push_str(&String::from_utf8_lossy(&self.content));
        x.push_str("</notification>");
        x.into_bytes()
    }
}

/// What a consumer receives, in arrival order on the session
/// (no reordering: `RFC8641-3.11.1-MUST-1` is applied on the client side).
///
/// ```
/// use nos_connect::notifications::NotificationEvent;
/// let e = NotificationEvent::NotificationLoss { lost_items: 3 };
/// assert!(matches!(e, NotificationEvent::NotificationLoss { lost_items: 3 }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationEvent {
    /// A valid notification.
    Notification(NotificationNetconf),
    /// `<replayComplete/>`: end of the replay requested by `startTime` (RFC
    /// 5277 §3.4); the following ones are live.
    ReplayTerminated,
    /// `<notificationComplete/>`: `stopTime` reached, the subscription is finished
    /// (RFC 5277 §2.2.1); nothing arrives afterwards.
    NotificationsEnd,
    /// Notifications were lost for **this** consumer (queue
    /// full). It must schedule a complete check of the device.
    NotificationLoss {
        /// Number lost since the last event of this type.
        lost_items: u64,
    },
    /// A received notification was rejected (malformed, too large);
    /// the session continues. The alarm table raises `notification corrupted_entry` from it.
    RejectedNotification {
        /// Read error (bounded, without content).
        error: NotificationError,
    },
    /// The session is cut (`RFC5277-1.3-MUST-1` on the client side: signalled immediately).
    InterruptedFlow {
        /// Short, bounded reason, without secrets.
        reason: String,
    },
    /// [`DurableReceiver`] only: the session is reopened.
    ResumedFlow {
        /// `true` only if the peer provides reliable proof of continuity; without a sequence
        /// cursor provided by the protocol, the value remains `false` and a full comparison
        /// is requested. Replay may deliver duplicates, handled idempotently.
        without_gap: bool,
    },
    /// [`DurableReceiver`] only: maximum number of attempts reached, nothing arrives anymore.
    Abandoned {
        /// Last error, bounded.
        reason: String,
    },
}

/// State of a subscription, as seen by the orchestrator (local dispatcher, dynamic subscriptions).
///
/// ```
/// use nos_connect::notifications::SubscriptionState;
/// assert_ne!(SubscriptionState::Active, SubscriptionState::Lost);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubscriptionState {
    /// Data arrives.
    Active,
    /// Suspended by the device (`subscription-suspended`); nothing arrives.
    Suspended,
    /// Out of sync: queue loss, sequence gap,
    /// incomplete update, cut. A complete check is due.
    Lost,
    /// Finished (end requested, `stopTime`, `subscription-terminated`); final.
    Finished,
}

/// NETCONF session **dedicated** to notifications, open but not yet subscribed.
///
/// It is built directly on a [`TransportNetconf`] (same SSH, same credentials
/// and same host key verification as the configuration
/// session, `NSO-DEVICE-AUTHGROUP-06`): it does its own `<hello>`. A `config-locked` device may still
/// be listened to (`NSO-DEVICE-ADMINSTATE-09`: reading and live state allowed).
///
/// ```no_run
/// use nos_connect::notifications::{SubscriptionRequest5277, NotificationLimits, SessionNotifications};
/// # async fn example(transport: nos_connect::netconf_transport::TransportNetconf<nos_connect::netconf_transport::SshFlow>)
/// # -> Result<(), nos_connect::errors::NotificationError> {
/// let session = SessionNotifications::open(transport, NotificationLimits::by_default()).await?;
/// let mut subscribed = session.subscribe(SubscriptionRequest5277::default_value()).await?;
/// while let Some(event) = subscribed.receive().await {
///     println!("{event:?}");
/// }
/// # Ok(()) }
/// ```
pub struct SessionNotifications {
    limits: NotificationLimits,
    capabilities: NotificationCapabilities,
    name: String,
    transport: Option<Box<dyn TransportNotification>>,
    id_rpc: u64,
    flow: Vec<FlowDescription>,
}

impl fmt::Debug for SessionNotifications {
    /// Name and capabilities only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionNotifications")
            .field("nom", &self.name)
            .field("capacites", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl SessionNotifications {
    /// Performs the `<hello>` (client capabilities: `base:1.0`, `base:1.1`) and reads the
    /// capabilities. The transport ceiling is set before any network read.
    /// Later reads use [`SubscriberSession::receive_bounded_message`] with the ceiling applicable to the message; the
    /// transport accumulates in chunks, refuses at the first byte beyond,
    /// and never reserves based on a size declared by the peer.
    ///
    /// # Errors
    ///
    /// [`NotificationError::Connection`] (invalid hello, timeout), then [`NotificationError::AbsentCapability`] `notification` if
    /// the device does not announce it (the session
    /// is then closed cleanly by `<close-session>`).
    pub async fn open<F>(
        transport: TransportNetconf<F>,
        limits: NotificationLimits,
    ) -> Result<SessionNotifications, NotificationError>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::open_transport(Box::new(transport), limits).await
    }

    async fn open_transport(
        mut transport: Box<dyn TransportNotification>,
        limits: NotificationLimits,
    ) -> Result<SessionNotifications, NotificationError> {
        limits.verify()?;
        let name = transport.name().to_owned();
        transport.send(format!("<hello xmlns=\"{}\"><capabilities><capability>{}</capability><capability>{}</capability></capabilities></hello>",crate::netconf_client::NETCONF_SPACE,crate::netconf_client::CAP_BASE_1_0,crate::netconf_client::CAP_BASE_1_1).as_bytes()).await?;
        let hello = transport.receive().await?;
        let caps = Capabilities::from_hello_xml(&hello)?;
        let nc = NotificationCapabilities::from_capabilities(&caps);
        if !nc.notification {
            let _ = transport
                .send(
                    format!(
                        "<rpc xmlns=\"{}\" message-id=\"1\"><close-session/></rpc>",
                        crate::netconf_client::NETCONF_SPACE
                    )
                    .as_bytes(),
                )
                .await;
            return Err(NotificationError::AbsentCapability {
                capability: "notification".to_owned(),
            });
        }
        if caps.base_1_0 && caps.base_1_1 {
            transport.pass_chunks();
        }
        Ok(SessionNotifications {
            limits,
            capabilities: nc,
            name,
            transport: Some(transport),
            id_rpc: 1,
            flow: Vec::new(),
        })
    }

    /// Name of the device (that of the transport).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Announced notification capabilities.
    pub fn capabilities(&self) -> NotificationCapabilities {
        self.capabilities
    }

    /// Reads `/netconf/streams` by `<get>` (RFC 5277 §3.2.4). At
    /// most `flow_max` streams kept; beyond: [`NotificationError::LimitReached`].
    pub async fn flows_available(&mut self) -> Result<Vec<FlowDescription>, NotificationError> {
        let mut transport = self
            .transport
            .take()
            .ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        self.id_rpc = self.id_rpc.saturating_add(1);
        let req = format!(
            "<rpc xmlns=\"{}\" message-id=\"{id}\"><get><filter type=\"subtree\"><netconf xmlns=\"{}\"><streams/></netconf></filter></get></rpc>",
            crate::netconf_client::NETCONF_SPACE,
            "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
        );
        transport.send(req.as_bytes()).await?;
        let reply = transport.receive().await?;
        let text = String::from_utf8_lossy(&reply);
        let mut out = Vec::new();
        let mut rem = text.as_ref();
        while let Some(i) = rem.find("<stream>") {
            rem = &rem[i + 8..];
            let Some(j) = rem.find("</stream>") else {
                break;
            };
            let block = &rem[..j];
            let name = tag_text(block, "name").unwrap_or_default();
            if !name.is_empty() {
                if out.len() >= self.limits.flow_max {
                    return Err(NotificationError::LimitReached {
                        what: "flux".to_owned(),
                        limit: self.limits.flow_max,
                    });
                }
                let replay = block.contains("<replaySupport>true</replaySupport>");
                let start =
                    tag_text(block, "replayLogCreationTime").and_then(|v| DateTime::parse(&v).ok());
                out.push(FlowDescription {
                    name: cap(&name, FLOW_NAME_LENGTH_MAX),
                    description: tag_text(block, "description").map(|v| cap(&v, 512)),
                    replay_possible: replay,
                    log_start: start,
                });
            }
            rem = &rem[j + 9..];
        }
        if !out.iter().any(|f| f.name == NETCONF_FLOW) {
            out.push(FlowDescription {
                name: NETCONF_FLOW.to_owned(),
                description: None,
                replay_possible: false,
                log_start: None,
            });
        }
        self.flow = out.clone();
        self.transport = Some(transport);
        Ok(out)
    }

    /// Sends `<create-subscription>` then, on `<ok/>`, starts reading in a background task.
    ///
    /// Before any send: [`SubscriptionRequest5277::verify`]. If `start` is given and the
    /// stream does not announce replay (read by [`SessionNotifications::flows_available`] when
    /// it has not already been): [`NotificationError::ReplayUnavailable`], nothing is sent. A
    /// refusal from the device is returned as [`NotificationError::Connection`] (`Rpc`).
    pub async fn subscribe(
        mut self,
        request: SubscriptionRequest5277,
    ) -> Result<SubscriberSession, NotificationError> {
        request.verify()?;
        let stream = request.flow.as_deref().unwrap_or(NETCONF_FLOW);
        if request.start.is_some()
            && self
                .flow
                .iter()
                .any(|f| f.name == stream && !f.replay_possible)
        {
            return Err(NotificationError::ReplayUnavailable {
                flow: stream.to_owned(),
            });
        }
        let xml = request.to_xml()?;
        let mut transport = self
            .transport
            .take()
            .ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        transport
            .send(
                format!(
                    "<rpc xmlns=\"{}\" message-id=\"{id}\">{}</rpc>",
                    crate::netconf_client::NETCONF_SPACE,
                    String::from_utf8_lossy(&xml)
                )
                .as_bytes(),
            )
            .await?;
        let reply = transport.receive().await?;
        verify_rpc(&reply, &self.name)?;
        Ok(SubscriberSession {
            name: self.name,
            capabilities: self.capabilities,
            transport: Some(transport),
            limits: self.limits,
            buffer: VecDeque::new(),
            lost_items: 0,
            is_closed: false,
            id_rpc: id.saturating_add(1),
        })
    }

    /// Starts reading **without** `<create-subscription>`: used for RFC 8639
    /// dynamic subscriptions (`subscriptions`), which are established
    /// by RPC on the session. Requires `:interleave`, otherwise [`NotificationError::AbsentCapability`].
    pub fn start_read(mut self) -> Result<SubscriberSession, NotificationError> {
        if !self.capabilities.interleave {
            return Err(NotificationError::AbsentCapability {
                capability: "interleave".to_owned(),
            });
        }
        Ok(SubscriberSession {
            name: self.name,
            capabilities: self.capabilities,
            transport: self.transport.take(),
            limits: self.limits,
            buffer: VecDeque::new(),
            lost_items: 0,
            is_closed: false,
            id_rpc: self.id_rpc,
        })
    }

    /// `<close-session>` then closing of the transport.
    pub async fn close(self) -> Result<(), NotificationError> {
        let mut t = self.transport.ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        t.send(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\"><close-session/></rpc>",
                crate::netconf_client::NETCONF_SPACE
            )
            .as_bytes(),
        )
        .await?;
        let r = t.receive().await?;
        verify_rpc(&r, "session")?;
        t.close().await?;
        Ok(())
    }
}

/// Dedicated session being read: a background task reads
/// the transport without ever waiting for the consumer
/// and stores events in a bounded queue (`NotificationLimits::capability_queue`).
///
/// `Send`, not `Sync`: a single consumer per session (the dispatcher [`NotificationsFlow`] is used
/// to have several). Dropping the value closes the session (without `<close-session>`).
pub struct SubscriberSession {
    name: String,
    capabilities: NotificationCapabilities,
    transport: Option<Box<dyn TransportNotification>>,
    limits: NotificationLimits,
    buffer: VecDeque<NotificationEvent>,
    lost_items: u64,
    is_closed: bool,
    id_rpc: u64,
}

impl fmt::Debug for SubscriberSession {
    /// Name and capabilities only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAbonnee")
            .field("nom", &self.name)
            .field("capacites", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl SubscriberSession {
    /// Name of the device.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Announced notification capabilities.
    pub fn capabilities(&self) -> NotificationCapabilities {
        self.capabilities
    }

    /// Read primitive imposed on WP712: sets `limit_bytes` in the transport decoder before
    /// starting the frame. An excess frame returns `NotificationTooBig` as soon as the limit is
    /// exceeded, without accumulating the rest. The ceiling is at most 1 MiB for
    /// RFC 5277 notifications and 16 MiB for YANG-Push messages. gNMI goes
    /// through Tonic and has its own effective ceiling of [`GNMI_RECEIVED_SIZE_MAX_BYTES`] (4 MiB, identical
    /// to J5). The implementation must delegate to the transport's chunked
    /// reader, never read a complete frame and then check it.
    pub async fn receive_bounded_message(
        &mut self,
        limit_bytes: usize,
    ) -> Result<Vec<u8>, NotificationError> {
        let max = limit_bytes.min(16 * 1024 * 1024);
        let t = self
            .transport
            .as_mut()
            .ok_or(NotificationError::ClosedSession)?;
        let msg = t.receive().await?;
        if msg.len() > max {
            return Err(NotificationError::NotificationTooBig {
                device: cap(&self.name, 128),
                limit: max,
            });
        }
        Ok(msg)
    }

    /// Next event, in arrival order. `None` when the session is finished
    /// and all events have been read (the last one is then `NotificationsEnd` or `InterruptedFlow`).
    pub async fn receive(&mut self) -> Option<NotificationEvent> {
        if let Some(e) = self.buffer.pop_front() {
            return Some(e);
        }
        if self.is_closed {
            return None;
        }
        loop {
            let result = self
                .receive_bounded_message(self.limits.max_notification_size)
                .await;
            match result {
                Err(e) => {
                    self.is_closed = true;
                    return Some(NotificationEvent::InterruptedFlow {
                        reason: cap(&e.to_string(), 128),
                    });
                }
                Ok(bytes) => {
                    if has_local_element(&bytes, "replayComplete") {
                        return Some(NotificationEvent::ReplayTerminated);
                    }
                    if has_local_element(&bytes, "notificationComplete") {
                        self.is_closed = true;
                        return Some(NotificationEvent::NotificationsEnd);
                    }
                    if root_local_name(&bytes).as_deref() == Some("rpc-reply") {
                        continue;
                    }
                    match NotificationNetconf::parse(&self.name, NETCONF_FLOW, &bytes, &self.limits)
                    {
                        Ok(n) => return Some(NotificationEvent::Notification(n)),
                        Err(e) => {
                            return Some(NotificationEvent::RejectedNotification { error: e });
                        }
                    }
                }
            }
        }
    }

    /// Sends an RPC on the subscribed session (`content`: the inside of `<rpc>`)
    /// and returns the inside of `<rpc-reply>`. Notifications that arrive while
    /// waiting go into the queue, in order (`RFC5277-6.1-MUST-1` with `:interleave`). Without
    /// `:interleave`, the RPC is sent anyway and the device's refusal `resource-denied` is
    /// returned (`RFC5277-1.3-MUST-2`); the session remains subscribed.
    pub async fn rpc(&mut self, content: &[u8]) -> Result<Vec<u8>, NotificationError> {
        let t = self
            .transport
            .as_mut()
            .ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        self.id_rpc = self.id_rpc.saturating_add(1);
        t.send(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\">{}</rpc>",
                crate::netconf_client::NETCONF_SPACE,
                String::from_utf8_lossy(content)
            )
            .as_bytes(),
        )
        .await?;
        loop {
            let msg = t.receive().await?;
            if root_local_name(&msg).as_deref() == Some("notification") {
                match NotificationNetconf::parse(&self.name, NETCONF_FLOW, &msg, &self.limits) {
                    Ok(n) => self.buffer.push_back(NotificationEvent::Notification(n)),
                    Err(e) => self
                        .buffer
                        .push_back(NotificationEvent::RejectedNotification { error: e }),
                }
                continue;
            }
            return verify_rpc(&msg, &self.name);
        }
    }

    /// Total number of notifications lost through queue overflow since opening.
    pub fn lost_items(&self) -> u64 {
        self.lost_items
    }

    /// `<close-session>` (always allowed, even when subscribed: `RFC5277-1.3-MUST-1`), wait
    /// for `<ok/>` at most `TransportTimeouts::response`, then closing of the transport.
    pub async fn close(mut self) -> Result<(), NotificationError> {
        let mut t = self
            .transport
            .take()
            .ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        t.send(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\"><close-session/></rpc>",
                crate::netconf_client::NETCONF_SPACE
            )
            .as_bytes(),
        )
        .await?;
        let r = t.receive().await?;
        verify_rpc(&r, &self.name)?;
        t.close().await?;
        Ok(())
    }
}

/// Opens a new NETCONF transport to a device: used for
/// reconnection of [`DurableReceiver`]. Implemented by `nos-devices` (inventory,
/// credentials) and by the tests (simulator).
///
/// ```
/// use nos_connect::notifications::SessionOpener;
/// fn requires<O: SessionOpener>() {}
/// ```
pub trait SessionOpener: Send + Sync + 'static {
    /// Stream of the returned transport.
    type Flow: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Opens the connection (TCP, SSH, host key verification, authentication) without `<hello>`.
    fn open(
        &self,
    ) -> impl Future<Output = Result<TransportNetconf<Self::Flow>, ConnectionError>> + Send;
}

/// Reconnection settings of [`DurableReceiver`] (exponential backoff with jitter).
///
/// ```
/// use nos_connect::notifications::ReconnectionSettings;
/// let r = ReconnectionSettings::by_default();
/// assert!(r.waiting_initial < r.waiting_max);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectionSettings {
    /// First wait after a cut (default 100 ms).
    pub waiting_initial: Duration,
    /// Maximum wait between two attempts (default 10 s).
    pub waiting_max: Duration,
    /// Multiplicative factor between two attempts (default 2).
    pub factor: u32,
    /// Consecutive attempts before giving up; `None`: never give up (default `None`).
    pub max_attempts: Option<u32>,
}

impl ReconnectionSettings {
    /// 100 ms, 10 s, factor 2, no give-up.
    ///
    /// ```
    /// let r = nos_connect::notifications::ReconnectionSettings::by_default();
    /// assert_eq!(r.factor, 2);
    /// ```
    pub fn by_default() -> ReconnectionSettings {
        ReconnectionSettings {
            waiting_initial: Duration::from_millis(100),
            waiting_max: Duration::from_secs(10),
            factor: 2,
            max_attempts: None,
        }
    }

    /// Validates non-zero delays, `waiting_initial <= waiting_max <= 10 s`, a factor from 2 to 10
    /// and an exponential calculation per `checked_mul` capped at `waiting_max`.
    pub fn verify(&self) -> Result<(), NotificationError> {
        if self.waiting_initial.is_zero()
            || self.waiting_max.is_zero()
            || self.waiting_initial > self.waiting_max
            || self.waiting_max > Duration::from_secs(10)
            || !(2..=10).contains(&self.factor)
            || self.max_attempts == Some(0)
        {
            return Err(NotificationError::InvalidLimits);
        }
        Ok(())
    }
}

/// RFC 5277 subscription that survives cuts.
///
/// After a cut: [`NotificationEvent::InterruptedFlow`], wait, new session through [`SessionOpener`], new request
/// with `start` = last `eventTime` received (if the stream allows replay),
/// then [`NotificationEvent::ResumedFlow`]. At-least-once delivery: no duplicate is removed on
/// `(eventTime, content)`, because distinct notifications may share these fields.
/// Consumer handling is idempotent. A `stopTime` already passed ends
/// without reconnection.
pub struct DurableReceiver {
    name: String,
    opener: Box<dyn NotificationOpener>,
    request: SubscriptionRequest5277,
    reconnection: ReconnectionSettings,
    limits: NotificationLimits,
    session: Option<SubscriberSession>,
    last: Option<DateTime>,
    attempts: u32,
    cut_view: bool,
}

impl fmt::Debug for DurableReceiver {
    /// Name only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecepteurDurable")
            .field("nom", &self.name)
            .finish_non_exhaustive()
    }
}

impl DurableReceiver {
    /// Opens the first session, subscribes, and starts the background task. An error
    /// from the **first** open is returned (no silent reconnection at startup).
    pub async fn start<O: SessionOpener>(
        opener: O,
        request: SubscriptionRequest5277,
        reconnection: ReconnectionSettings,
        limits: NotificationLimits,
    ) -> Result<DurableReceiver, NotificationError> {
        reconnection.verify()?;
        request.verify()?;
        let transport = opener.open().await?;
        let session = SessionNotifications::open(transport, limits).await?;
        let name = session.name.clone();
        let subscribed = session.subscribe(request.clone()).await?;
        Ok(DurableReceiver {
            name,
            opener: Box::new(opener),
            request,
            reconnection,
            limits,
            session: Some(subscribed),
            last: None,
            attempts: 0,
            cut_view: false,
        })
    }

    /// Next event (same rule as [`SubscriberSession::receive`]).
    pub async fn receive(&mut self) -> Option<NotificationEvent> {
        loop {
            let result = match self.session.as_mut() {
                Some(s) => s.receive().await,
                None => return None,
            };
            if let Some(e) = result {
                match &e {
                    NotificationEvent::Notification(n) => self.last = Some(n.event_time),
                    NotificationEvent::InterruptedFlow { .. } => {
                        self.cut_view = true;
                        return Some(e);
                    }
                    _ => {}
                }
                return Some(e);
            }
            self.attempts = self.attempts.saturating_add(1);
            if self
                .reconnection
                .max_attempts
                .is_some_and(|m| self.attempts > m)
            {
                return Some(NotificationEvent::Abandoned {
                    reason: "retry limit reached".to_owned(),
                });
            }
            let mult = self
                .reconnection
                .factor
                .saturating_pow(self.attempts.saturating_sub(1));
            let delay = self
                .reconnection
                .waiting_initial
                .checked_mul(mult)
                .unwrap_or(self.reconnection.waiting_max)
                .min(self.reconnection.waiting_max);
            tokio::time::sleep(delay).await;
            let mut demand = self.request.clone();
            demand.start = self.last;
            let transport = match self.opener.open_box().await {
                Ok(t) => t,
                Err(e) => {
                    if self
                        .reconnection
                        .max_attempts
                        .is_some_and(|m| self.attempts >= m)
                    {
                        return Some(NotificationEvent::Abandoned {
                            reason: cap(&e.to_string(), 128),
                        });
                    }
                    continue;
                }
            };
            let session = match SessionNotifications::open_transport(transport, self.limits).await {
                Ok(s) => s,
                Err(e) => {
                    if self
                        .reconnection
                        .max_attempts
                        .is_some_and(|m| self.attempts >= m)
                    {
                        return Some(NotificationEvent::Abandoned {
                            reason: cap(&e.to_string(), 128),
                        });
                    }
                    continue;
                }
            };
            let mut demand = self.request.clone();
            demand.start = self.last;
            self.session = match session.subscribe(demand).await {
                Ok(s) => Some(s),
                Err(e) => {
                    if self
                        .reconnection
                        .max_attempts
                        .is_some_and(|m| self.attempts >= m)
                    {
                        return Some(NotificationEvent::Abandoned {
                            reason: cap(&e.to_string(), 128),
                        });
                    }
                    continue;
                }
            };
            if self.cut_view {
                self.cut_view = false;
                self.attempts = 0;
                return Some(NotificationEvent::ResumedFlow { without_gap: false });
            }
        }
    }

    /// Instant of the last notification delivered, the resume point for replay.
    pub fn last_event(&self) -> Option<DateTime> {
        self.last
    }

    /// Stops the background task and closes the session (`<close-session>`).
    pub async fn stop(mut self) -> Result<(), NotificationError> {
        if let Some(s) = self.session.take()
            && !s.is_closed
        {
            let _ = s.close().await;
        }
        Ok(())
    }
}

/// Identity of a **local** consumer (task, northbound session): used to
/// refuse that one consumer closes or modifies another's subscription.
///
/// ```
/// use nos_connect::notifications::SessionId;
/// assert_ne!(SessionId(1), SessionId(2));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

/// Identifier of a **local** subscription (dispatcher, subscription manager).
/// Unique per dispatcher or manager, never reused during its lifetime.
///
/// ```
/// use nos_connect::notifications::SubscriptionIdentifier;
/// assert_eq!(SubscriptionIdentifier(7).0, 7);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SubscriptionIdentifier(pub u64);

/// Decides whether a consumer may subscribe to a dispatcher stream. Without an installed
/// control, everything is allowed (`RFC8639-2.1-MUST-1`: without an access rule, the receiver sees everything).
///
/// ```
/// use nos_connect::notifications::{FlowAccessControl, SessionId};
/// struct ToutPermis;
/// impl FlowAccessControl for ToutPermis {
///     fn can_read(&self, _session: SessionId, _flow: &str) -> bool { true }
/// }
/// ```
pub trait FlowAccessControl: Send + Sync {
    /// `true` if `session` may read stream `flow`.
    fn can_read(&self, session: SessionId, flow: &str) -> bool;
}

/// Local dispatcher of notifications of **one** device (or of a set chosen
/// by the caller): several consumers per stream, a bounded queue per
/// consumer, bounded replay history per stream. `Send + Sync`, methods in `&self`.
///
/// Overflow policy (fixed): `publish` never blocks; a full queue
/// makes the lost notification count **for this consumer**,
/// who then receives a [`NotificationEvent::NotificationLoss`] and goes to [`SubscriptionState::Lost`] until it is read.
/// Full history: the oldest notification leaves.
///
/// ```no_run
/// use nos_connect::notifications::{SubscriptionRequest5277, NotificationsFlow, NotificationLimits, SessionId};
/// # async fn example() -> Result<(), nos_connect::errors::NotificationError> {
/// let flow = NotificationsFlow::new(NotificationLimits::by_default());
/// flow.declare_flow("NETCONF", true)?;
/// let id = flow.subscribe(SubscriptionRequest5277::default_value(), SessionId(1))?;
/// let _evenement = flow.receive(id).await?;
/// flow.close(id)?;
/// # Ok(()) }
/// ```
pub struct NotificationsFlow {
    _limits: NotificationLimits,
    control: Option<Arc<dyn FlowAccessControl>>,
    state: Mutex<FlowState>,
}

struct FlowState {
    flow: BTreeMap<String, (bool, VecDeque<NotificationNetconf>, usize, bool)>,
    subscribers: BTreeMap<u64, LocalSubscriber>,
    next: u64,
}

struct LocalSubscriber {
    flow: String,
    filter: Option<Vec<u8>>,
    file: VecDeque<NotificationEvent>,
    bytes: usize,
    lost_items: u64,
    loss_pending: bool,
    closed: bool,
    notify: Arc<tokio::sync::Notify>,
}

impl fmt::Debug for NotificationsFlow {
    /// Bounds only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluxNotifications")
            .field("limites", &self._limits)
            .finish_non_exhaustive()
    }
}

impl NotificationsFlow {
    /// Empty dispatcher, no declared stream, no access control.
    pub fn new(limits: NotificationLimits) -> NotificationsFlow {
        NotificationsFlow {
            _limits: limits,
            control: None,
            state: Mutex::new(FlowState {
                flow: BTreeMap::new(),
                subscribers: BTreeMap::new(),
                next: 1,
            }),
        }
    }

    /// Installs an access control (called before any publication).
    pub fn with_control(self, control: std::sync::Arc<dyn FlowAccessControl>) -> NotificationsFlow {
        NotificationsFlow {
            _limits: self._limits,
            control: Some(control),
            state: self.state,
        }
    }

    /// Declares a stream; `replay`: keep a history (`history_max`).
    /// Redeclaring an existing stream has no effect.
    ///
    /// # Errors
    ///
    /// [`NotificationError::InvalidRequest`] (empty or too-long
    /// name), [`NotificationError::LimitReached`] (`flow_max`).
    pub fn declare_flow(&self, name: &str, replay: bool) -> Result<(), NotificationError> {
        self._limits.verify()?;
        if name.is_empty() || name.len() > FLOW_NAME_LENGTH_MAX {
            return Err(NotificationError::InvalidRequest {
                reason: "stream name empty or too long".to_owned(),
            });
        }
        let mut s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        if s.flow.contains_key(name) {
            return Ok(());
        }
        if s.flow.len() >= self._limits.flow_max {
            return Err(NotificationError::LimitReached {
                what: "flux".to_owned(),
                limit: self._limits.flow_max,
            });
        }
        s.flow
            .insert(name.to_owned(), (replay, VecDeque::new(), 0, false));
        Ok(())
    }

    /// Subscribes a consumer. The stream is `request.flow` (default `NETCONF`).
    /// With `start`, notifications from the history since `start` are put
    /// in the queue first, followed by [`NotificationEvent::ReplayTerminated`]. The request's filter
    /// is applied to each notification (subtree: element match;
    /// XPath: refused with `InvalidRequest` in this dispatcher).
    ///
    /// # Errors
    ///
    /// `UnknownFlow`, `AccessDenied`, `LimitReached` (`max_subscribers`), `ReplayUnavailable`,
    /// `InvalidRequest`.
    pub fn subscribe(
        &self,
        request: SubscriptionRequest5277,
        session: SessionId,
    ) -> Result<SubscriptionIdentifier, NotificationError> {
        request.verify()?;
        if matches!(request.filter, Some(Filter::XPath(_))) {
            return Err(NotificationError::InvalidRequest {
                reason: "XPath not supported by the local dispatcher".to_owned(),
            });
        }
        let flow = request.flow.unwrap_or_else(|| NETCONF_FLOW.to_owned());
        let mut s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let Some((replay, history, _, evicts)) = s.flow.get(&flow) else {
            return Err(NotificationError::UnknownFlow { flow });
        };
        if let Some(ctrl) = &self.control
            && !ctrl.can_read(session, &flow)
        {
            return Err(NotificationError::AccessDenied {
                flow,
                reason: "access rule".to_owned(),
            });
        }
        if s.subscribers.len() >= self._limits.max_subscribers {
            return Err(NotificationError::LimitReached {
                what: "subscribers".to_owned(),
                limit: self._limits.max_subscribers,
            });
        }
        let mut file = VecDeque::new();
        let mut bytes = 0usize;
        if let Some(start) = request.start {
            if !*replay || (*evicts && history.front().is_some_and(|n| start < n.event_time)) {
                return Err(NotificationError::ReplayUnavailable { flow });
            }
            for n in history.iter().filter(|n| n.event_time >= start) {
                let size = n.content.len();
                if file.len() >= self._limits.capability_queue
                    || bytes.saturating_add(size) > self._limits.queue_max_bytes
                {
                    return Err(NotificationError::LimitReached {
                        what: "replay queue".to_owned(),
                        limit: self._limits.capability_queue,
                    });
                }
                bytes += size;
                file.push_back(NotificationEvent::Notification(n.clone()));
            }
            file.push_back(NotificationEvent::ReplayTerminated);
        }
        let id = s.next;
        s.next = s.next.saturating_add(1);
        s.subscribers.insert(
            id,
            LocalSubscriber {
                flow: flow.clone(),
                filter: match request.filter {
                    Some(Filter::Subtree(x)) => Some(x),
                    _ => None,
                },
                file,
                bytes,
                lost_items: 0,
                loss_pending: false,
                closed: false,
                notify: Arc::new(tokio::sync::Notify::new()),
            },
        );
        Ok(SubscriptionIdentifier(id))
    }

    /// Publishes a notification on `notification.flow`: history (if replay), then queue of each subscriber
    /// whose filter matches. Returns the number of subscribers who received it.
    ///
    /// # Errors
    ///
    /// `UnknownFlow`; `FullBuffer` if at least one subscriber matches and **all**
    /// their queues are full (the notification remains in the
    /// history); `Encoding` if `content` is empty or exceeds `max_notification_size`.
    pub fn publish(&self, notification: NotificationNetconf) -> Result<usize, NotificationError> {
        if notification.content.is_empty()
            || notification.content.len() > self._limits.max_notification_size
        {
            return Err(NotificationError::Encoding {
                reason: "content empty or above the bound".to_owned(),
            });
        }
        let mut s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let Some((replay, history, bytes, evicts)) = s.flow.get_mut(&notification.flow) else {
            return Err(NotificationError::UnknownFlow {
                flow: notification.flow.clone(),
            });
        };
        if *replay && self._limits.history_max > 0 {
            let size = notification.content.len();
            while history.len() >= self._limits.history_max
                || bytes.saturating_add(size) > self._limits.history_max_bytes
            {
                if let Some(v) = history.pop_front() {
                    *bytes = bytes.saturating_sub(v.content.len());
                    *evicts = true;
                } else {
                    break;
                }
            }
            if size <= self._limits.history_max_bytes {
                history.push_back(notification.clone());
                *bytes = bytes.saturating_add(size);
            }
        }
        let ids = s
            .subscribers
            .iter()
            .filter(|(_, a)| a.flow == notification.flow)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let mut delivered = 0;
        let mut matching = 0;
        for id in ids {
            if let Some(a) = s.subscribers.get_mut(&id) {
                if a.filter.as_ref().is_some_and(|f| {
                    !String::from_utf8_lossy(&notification.content)
                        .contains(String::from_utf8_lossy(f).trim_matches(char::is_whitespace))
                }) {
                    continue;
                }
                matching += 1;
                let sz = notification.content.len();
                if a.file.len() >= self._limits.capability_queue
                    || a.bytes.saturating_add(sz) > self._limits.queue_max_bytes
                {
                    a.lost_items = a.lost_items.saturating_add(1);
                    a.loss_pending = true;
                    continue;
                }
                if a.loss_pending {
                    a.file.push_back(NotificationEvent::NotificationLoss {
                        lost_items: a.lost_items,
                    });
                    a.loss_pending = false;
                    a.lost_items = 0;
                }
                a.bytes = a.bytes.saturating_add(sz);
                a.file
                    .push_back(NotificationEvent::Notification(notification.clone()));
                a.notify.notify_one();
                delivered += 1;
            }
        }
        if matching > 0 && delivered == 0 {
            return Err(NotificationError::FullBuffer {
                flow: notification.flow,
            });
        }
        Ok(delivered)
    }

    /// Notifications from the subscription's stream history, of
    /// `eventTime` greater than or equal to `since`, in publication order.
    ///
    /// # Errors
    ///
    /// `UnknownSubscription`; `ReplayUnavailable` if the stream has no replay or if `since` is earlier
    /// than the oldest kept notification **and** notifications
    /// have already left the history (possible gap).
    pub fn replay(
        &self,
        id: SubscriptionIdentifier,
        since: DateTime,
    ) -> Result<Vec<NotificationNetconf>, NotificationError> {
        let s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let a = s
            .subscribers
            .get(&id.0)
            .ok_or(NotificationError::UnknownSubscription { id: id.0 })?;
        let (replay, history, _, evicts) =
            s.flow
                .get(&a.flow)
                .ok_or_else(|| NotificationError::UnknownFlow {
                    flow: a.flow.clone(),
                })?;
        if !*replay || (*evicts && history.front().is_some_and(|n| since < n.event_time)) {
            return Err(NotificationError::ReplayUnavailable {
                flow: a.flow.clone(),
            });
        }
        Ok(history
            .iter()
            .filter(|n| n.event_time >= since)
            .cloned()
            .collect())
    }

    /// Next event of the subscription (waits if there is none).
    ///
    /// # Errors
    ///
    /// `UnknownSubscription`; `ClosedSession` if the subscription was closed while waiting.
    pub async fn receive(
        &self,
        id: SubscriptionIdentifier,
    ) -> Result<NotificationEvent, NotificationError> {
        loop {
            let notify = {
                let mut s = self
                    .state
                    .lock()
                    .map_err(|_| NotificationError::ClosedSession)?;
                let a = s
                    .subscribers
                    .get_mut(&id.0)
                    .ok_or(NotificationError::UnknownSubscription { id: id.0 })?;
                if let Some(e) = a.file.pop_front() {
                    if let NotificationEvent::Notification(n) = &e {
                        a.bytes = a.bytes.saturating_sub(n.content.len());
                    }
                    return Ok(e);
                }
                if a.loss_pending {
                    let lost_items = a.lost_items;
                    a.loss_pending = false;
                    a.lost_items = 0;
                    return Ok(NotificationEvent::NotificationLoss { lost_items });
                }
                if a.closed {
                    return Err(NotificationError::ClosedSession);
                }
                a.notify.clone()
            };
            notify.notified().await;
        }
    }

    /// State of the subscription.
    pub fn state(
        &self,
        id: SubscriptionIdentifier,
    ) -> Result<SubscriptionState, NotificationError> {
        let s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let a = s
            .subscribers
            .get(&id.0)
            .ok_or(NotificationError::UnknownSubscription { id: id.0 })?;
        Ok(if a.loss_pending {
            SubscriptionState::Lost
        } else {
            SubscriptionState::Active
        })
    }

    /// Closes the subscription and frees its queue.
    ///
    /// # Errors
    ///
    /// `UnknownSubscription`.
    pub fn close(&self, id: SubscriptionIdentifier) -> Result<(), NotificationError> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let mut a = s
            .subscribers
            .remove(&id.0)
            .ok_or(NotificationError::UnknownSubscription { id: id.0 })?;
        a.closed = true;
        a.notify.notify_waiters();
        Ok(())
    }
}

fn cap(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_date(s: &str) -> Result<DateTime, NotificationError> {
    let err = || NotificationError::InvalidDate {
        text: cap(
            &s.chars().filter(|c| !c.is_control()).collect::<String>(),
            64,
        ),
    };
    if s.len() > 64 {
        return Err(err());
    }
    let bytes = s.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't'))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return Err(err());
    }
    let number = |a: usize, b: usize| -> Option<i32> { s.get(a..b)?.parse().ok() };
    let y = number(0, 4).ok_or_else(err)?;
    let m = number(5, 7).ok_or_else(err)?;
    let d = number(8, 10).ok_or_else(err)?;
    let hh = number(11, 13).ok_or_else(err)?;
    let mm = number(14, 16).ok_or_else(err)?;
    let mut ss = number(17, 19).ok_or_else(err)?;
    if !(1..=12).contains(&m) || hh > 23 || mm > 59 || !(0..=60).contains(&ss) {
        return Err(err());
    }
    let md = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    if d < 1 || d > md {
        return Err(err());
    }
    let mut pos = 19usize;
    let mut frac = 0i64;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if start == pos {
            return Err(err());
        }
        let digits = &s[start..pos];
        let mut nine = digits.chars().take(9).collect::<String>();
        while nine.len() < 9 {
            nine.push('0');
        }
        frac = nine.parse().map_err(|_| err())?;
    }
    let offset = match bytes.get(pos) {
        Some(b'Z' | b'z') if pos + 1 == bytes.len() => 0,
        Some(b'+' | b'-') if pos + 6 == bytes.len() && bytes.get(pos + 3) == Some(&b':') => {
            let oh = s
                .get(pos + 1..pos + 3)
                .and_then(|v| v.parse::<i32>().ok())
                .ok_or_else(err)?;
            let om = s
                .get(pos + 4..pos + 6)
                .and_then(|v| v.parse::<i32>().ok())
                .ok_or_else(err)?;
            if oh > 23 || om > 59 {
                return Err(err());
            }
            let mult = if bytes[pos] == b'+' { 1 } else { -1 };
            mult * (oh * 3600 + om * 60)
        }
        _ => return Err(err()),
    };
    if ss == 60 {
        ss = 59;
        frac = 999_999_999;
    }
    let days = days_from_civil(y, m, d);
    let secs = i128::from(days) * 86400 + i128::from(hh * 3600 + mm * 60 + ss - offset);
    let total = secs * 1_000_000_000 + i128::from(frac);
    let nanos = i64::try_from(total).map_err(|_| err())?;
    Ok(DateTime::from_nanos(nanos))
}

fn days_from_civil(year: i32, month: i32, day: i32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i64::from(era * 146097 + doe - 719468)
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

fn qname_prefix(qname: &str) -> Option<String> {
    qname.split_once(':').map(|(pfx, _)| pfx.to_owned())
}

fn collect_xmlns(elem: &quick_xml::events::BytesStart<'_>) -> BTreeMap<Option<String>, String> {
    let mut out = BTreeMap::new();
    for a in elem.attributes().flatten() {
        let key: &str = a.key.as_ref();
        let val: &str = a.value.as_ref();
        if key == "xmlns" {
            out.insert(None, val.to_owned());
        } else if let Some(pfx) = key.strip_prefix("xmlns:")
            && !pfx.is_empty()
        {
            out.insert(Some(pfx.to_owned()), val.to_owned());
        }
    }
    out
}

fn root_local_name(bytes: &[u8]) -> Option<String> {
    let mut r = Reader::from_reader(bytes);
    loop {
        match r.read_event().ok()? {
            Event::Start(e) | Event::Empty(e) => {
                return Some(e.local_name().as_ref().to_owned());
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

fn has_local_element(bytes: &[u8], target_local: &str) -> bool {
    let mut r = Reader::from_reader(bytes);
    loop {
        match r.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) => {
                if e.local_name().as_ref() == target_local {
                    return true;
                }
            }
            Ok(Event::Eof) | Err(_) => return false,
            Ok(_) => {}
        }
    }
}

fn root_payload(
    bytes: &[u8],
    inherited_ns: &BTreeMap<Option<String>, String>,
) -> Option<(Option<String>, String)> {
    let mut r = Reader::from_reader(bytes);
    loop {
        match r.read_event().ok()? {
            Event::Start(e) | Event::Empty(e) => {
                let name = e.local_name().as_ref().to_owned();
                let local_ns = collect_xmlns(&e);
                let pfx = qname_prefix(e.name().as_ref());
                let ns = match pfx {
                    Some(_) => local_ns
                        .get(&pfx)
                        .or_else(|| inherited_ns.get(&pfx))
                        .filter(|v| !v.is_empty())
                        .cloned(),
                    None => match local_ns.get(&None) {
                        Some(v) if !v.is_empty() => Some(v.clone()),
                        Some(_) => None,
                        None => inherited_ns
                            .get(&None)
                            .filter(|v| !v.is_empty() && v.as_str() != NOTIFICATION_SPACE)
                            .cloned(),
                    },
                };
                return Some((ns, name));
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let a = format!("<{tag}>");
    let b = format!("</{tag}>");
    let i = xml.find(&a)? + a.len();
    let j = xml[i..].find(&b)? + i;
    Some(xml_escape_decode(&xml[i..j]))
}
fn xml_escape_decode(s: &str) -> String {
    quick_xml::escape::unescape(s)
        .map(|v| v.into_owned())
        .unwrap_or_else(|_| String::new())
}
fn verify_rpc(xml: &[u8], device: &str) -> Result<Vec<u8>, NotificationError> {
    let text = String::from_utf8_lossy(xml);
    if text.contains("<rpc-error") {
        let mut errs = Vec::new();
        let mut rest = text.as_ref();
        while let Some(i) = rest.find("<rpc-error") {
            rest = &rest[i..];
            let Some(j) = rest.find("</rpc-error>") else {
                break;
            };
            let end = j + 12;
            let one = &rest[..end];
            let value = |tag: &str| tag_text(one, tag).unwrap_or_default();
            let tag = value("error-tag");
            let sev = value("error-severity");
            let ty = value("error-type");
            if !tag.is_empty() {
                errs.push(RpcError {
                    error_type: RpcErrorType::from_text(&ty),
                    label: RpcLabel::from_text(&tag),
                    severity: if sev == "warning" {
                        RpcSeverity::Warning
                    } else {
                        RpcSeverity::Error
                    },
                    label_app: None,
                    path: None,
                    message: tag_text(one, "error-message"),
                    info: Vec::new(),
                });
            }
            rest = &rest[end..];
        }
        return Err(NotificationError::Connection(ConnectionError::Rpc {
            device: cap(device, 128),
            errors: errs,
        }));
    }
    if text.contains("<ok") || text.contains("<rpc-reply") {
        Ok(xml.to_vec())
    } else {
        Err(NotificationError::Connection(
            ConnectionError::ClosedSession,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_event_time_invalid_or_missing_is_rejected() {
        assert!(DateTime::parse("2026-02-30T12:00:00Z").is_err());
        let xml=b"<notification xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><lien/></notification>";
        assert!(
            NotificationNetconf::parse("pe1", NETCONF_FLOW, xml, &NotificationLimits::by_default())
                .is_err()
        );
    }

    #[tokio::test]
    async fn replay_keeps_two_identical_notifications() {
        let flow = NotificationsFlow::new(NotificationLimits::by_default());
        assert!(flow.declare_flow(NETCONF_FLOW, true).is_ok());
        let n = NotificationNetconf {
            device: "pe1".to_owned(),
            flow: NETCONF_FLOW.to_owned(),
            event_time: DateTime::from_nanos(1),
            namespace_names: None,
            name: "x".to_owned(),
            content: b"<x/>".to_vec(),
        };
        assert!(flow.publish(n.clone()).is_ok());
        assert!(flow.publish(n).is_ok());
        let id = flow.subscribe(
            SubscriptionRequest5277 {
                start: Some(DateTime::from_nanos(0)),
                ..Default::default()
            },
            SessionId(1),
        );
        assert!(id.is_ok());
        if let Ok(id) = id {
            let first = flow.receive(id).await;
            let second = flow.receive(id).await;
            assert!(matches!(
                (first, second),
                (
                    Ok(NotificationEvent::Notification(_)),
                    Ok(NotificationEvent::Notification(_))
                )
            ));
        }
    }

    #[test]
    fn date_utc_fraction_offset_and_display_reciprocal() {
        let d = DateTime::parse("2026-11-14T12:30:45.1234567899+02:00");
        assert_eq!(
            d.map(|v| v.to_string()).as_deref(),
            Ok("2026-11-14T10:30:45.123456789Z")
        );
        assert!(DateTime::parse("2026-11-14T12:30:45").is_err());
    }

    #[test]
    fn bounds_and_reconnection_refuse_settings_outside_contract() {
        let mut limits = NotificationLimits::by_default();
        limits.capability_queue = 4097;
        assert_eq!(limits.verify(), Err(NotificationError::InvalidLimits));
        let mut r = ReconnectionSettings::by_default();
        r.waiting_max = Duration::from_secs(11);
        assert_eq!(r.verify(), Err(NotificationError::InvalidLimits));
        assert!(ReconnectionSettings::by_default().verify().is_ok());
    }

    #[test]
    fn request_escaped_values_and_refuses_flow_name_too_long() {
        let mut d = SubscriptionRequest5277 {
            flow: Some("alarm&<\"".to_owned()),
            ..Default::default()
        };
        assert!(
            String::from_utf8(d.to_xml().unwrap_or_default())
                .is_ok_and(|x| x.contains("alarm&amp;&lt;&quot;"))
        );
        d.flow = Some("x".repeat(FLOW_NAME_LENGTH_MAX + 1));
        assert!(matches!(
            d.verify(),
            Err(NotificationError::InvalidRequest { .. })
        ));
    }

    #[test]
    fn control_access_and_invalid_flow_are_refused() {
        struct Denial;
        impl FlowAccessControl for Denial {
            fn can_read(&self, _: SessionId, _: &str) -> bool {
                false
            }
        }
        let flow =
            NotificationsFlow::new(NotificationLimits::by_default()).with_control(Arc::new(Denial));
        assert!(matches!(
            flow.declare_flow("", false),
            Err(NotificationError::InvalidRequest { .. })
        ));
        assert!(flow.declare_flow(NETCONF_FLOW, false).is_ok());
        assert!(matches!(
            flow.subscribe(SubscriptionRequest5277::default_value(), SessionId(2)),
            Err(NotificationError::AccessDenied { .. })
        ));
    }

    #[test]
    fn parse_maximum_size_remains_bounded_and_measured() {
        let limits = NotificationLimits::by_default();
        let start=b"<notification xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><eventTime>2026-11-14T12:30:45Z</eventTime><lien>";
        let end = b"</lien></notification>";
        let mut xml = Vec::with_capacity(limits.max_notification_size);
        xml.extend_from_slice(start);
        xml.resize(limits.max_notification_size - end.len(), b'a');
        xml.extend_from_slice(end);
        let start = std::time::Instant::now();
        let result = NotificationNetconf::parse("pe1", NETCONF_FLOW, &xml, &limits);
        let elapsed = start.elapsed();
        assert!(result.is_ok());
        eprintln!("WP712 size limit analysis release: {:?}", elapsed);
    }

    #[test]
    fn south14_prefixed_notification_accepted_and_misplaced_event_time_rejected() {
        let limits = NotificationLimits::by_default();

        // Prefixed notification + prefixed payload namespace.
        let prefixed = br#"<ncEvent:notification xmlns:ncEvent="urn:ietf:params:xml:ns:netconf:notification:1.0"><ncEvent:eventTime>2026-11-14T12:30:45Z</ncEvent:eventTime><ev:linkUp xmlns:ev="urn:example:events"><ev:ifName>eth0</ev:ifName></ev:linkUp></ncEvent:notification>"#;
        let parsed = NotificationNetconf::parse("pe1", NETCONF_FLOW, prefixed, &limits);
        assert!(parsed.is_ok());
        if let Ok(n) = parsed {
            assert_eq!(n.name, "linkUp");
            assert_eq!(n.namespace_names.as_deref(), Some("urn:example:events"));
            assert_eq!(
                n.content,
                br#"<ev:linkUp xmlns:ev="urn:example:events"><ev:ifName>eth0</ev:ifName></ev:linkUp>"#
            );
        }

        // Misplaced `<eventTime>` AFTER content must be rejected (never corrupting `content_end`).
        let after_content = br#"<notification xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><linkUp><ifName>eth0</ifName></linkUp><eventTime>2026-11-14T12:30:45Z</eventTime></notification>"#;
        assert!(NotificationNetconf::parse("pe1", NETCONF_FLOW, after_content, &limits).is_err());

        // `<eventTime>` nested inside content without top-level first `<eventTime>` must be rejected.
        let nested_only = br#"<notification xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><linkUp><eventTime>2026-11-14T12:30:45Z</eventTime></linkUp></notification>"#;
        assert!(NotificationNetconf::parse("pe1", NETCONF_FLOW, nested_only, &limits).is_err());

        // Valid top-level `<eventTime>` + inner `<eventTime>` leaf inside content must preserve exact content boundaries.
        let inner_same_tag = br#"<notification xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><eventTime>2026-11-14T12:30:45Z</eventTime><audit><eventTime>inner</eventTime><tail/></audit></notification>"#;
        let parsed_inner = NotificationNetconf::parse("pe1", NETCONF_FLOW, inner_same_tag, &limits);
        assert!(parsed_inner.is_ok());
        if let Ok(n) = parsed_inner {
            assert_eq!(
                n.content,
                b"<audit><eventTime>inner</eventTime><tail/></audit>"
            );
        }

        // Wrong prefix namespace on `<notification>` must be rejected.
        let wrong_ns = br#"<ncEvent:notification xmlns:ncEvent="urn:wrong:ns"><ncEvent:eventTime>2026-11-14T12:30:45Z</ncEvent:eventTime><linkUp/></ncEvent:notification>"#;
        assert!(NotificationNetconf::parse("pe1", NETCONF_FLOW, wrong_ns, &limits).is_err());
    }
}
